"""Read-only host observations and optional Suricata EVE alert feed."""
import ipaddress
import json
import os
from collections import Counter, defaultdict, deque
from pathlib import Path
from statistics import median
from threading import Lock
import time
import logging
from datetime import datetime
import psutil
import cases
import sensor
import live_models

INTERVAL = 3
EVE = os.getenv("SKYNET_EVE")
managed = False
lock = Lock()
samples = deque(maxlen=300)
state = dict(connections=[], listeners=[], issues=[], eve="Off", updated=0, skipped=0)

def snapshot():
    with lock:
        return dict(state, samples=list(samples), pending=cases.pending(),inference=live_models.snapshot(),
                    sensor=sensor.status() if managed else None)

def observe():
    peers, listeners, names = [], [], {}
    destinations = defaultdict(set)
    for c in psutil.net_connections(kind="tcp"):
        if not c.laddr or c.status not in (psutil.CONN_ESTABLISHED,psutil.CONN_LISTEN):
            continue
        local = c.laddr.ip
        if ipaddress.ip_address(local).is_loopback:
            continue
        if c.pid not in names:
            try:
                names[c.pid] = psutil.Process(c.pid).name() if c.pid else "System"
            except (OSError,psutil.Error):
                names[c.pid] = "Unavailable"
        name = names[c.pid]
        item = dict(app=name,pid=c.pid,local=local,port=c.laddr.port)
        if c.status == psutil.CONN_LISTEN:
            listeners.append(item)
        elif c.raddr:
            ip = ipaddress.ip_address(c.raddr.ip)
            if ip.is_loopback:
                continue
            peers.append(dict(item,remote=str(ip),remote_port=c.raddr.port,
                              scope="Public" if ip.is_global else "Local / reserved"))
            if ip.is_global:
                destinations[(name,c.pid)].add(str(ip))
    peers.sort(key=lambda x:(x["app"],x["port"]))
    listeners.sort(key=lambda x:x["port"])
    return peers,listeners,destinations

class Feed:
    def __init__(self):
        self.file = None
        self.partial = b""
        self.skip = False
        self.invalid = 0
        self.started = False

    def read(self):
        if not EVE:
            return "Off"
        path = Path(EVE)
        stat = path.stat()
        if self.file:
            old = os.fstat(self.file.fileno())
            if old.st_ino != stat.st_ino or self.file.tell() > stat.st_size:
                self.file.close()
                self.file = None
        if not self.file:
            self.file = path.open("rb")
            if not self.started:
                self.file.seek(0,2)
            self.started = True
            self.partial = b""
            self.skip = False
        chunk = self.file.read(2**20)
        parts = (self.partial+chunk).split(b"\n")
        self.partial = parts.pop()
        for line in parts:
            if self.skip:
                self.skip = False
                continue
            try:
                event = json.loads(line)
                if managed and event.get("event_type")=="stats":
                    sensor.observe_stats(event)
                    continue
                if event.get("event_type")=="flow":
                    live_models.ingest(event)
                    continue
                if event.get("event_type") != "alert":
                    continue
                alert = event["alert"]
                src,dst = (str(ipaddress.ip_address(event[k])) for k in ("src_ip","dest_ip"))
                name = str(alert["signature"])[:180]
                severity = {1:"High",2:"Medium"}.get(int(alert.get("severity",3)),"Low")
                at = datetime.fromisoformat(event["timestamp"]).timestamp() if event.get("timestamp") else time.time()
                evidence = (f"{src} → {dst} • {event.get('proto','?')} • Destination port {event.get('dest_port','?')}"
                            f" • {str(event.get('timestamp',''))[:45]} • Signature {alert.get('signature_id','?')}")[:500]
                if managed and alert.get("signature_id")==sensor.SID:
                    sensor.check_id=cases.record("Sensor check","Low",name,evidence,
                        "Harmless demonstration traffic detected by Suricata. This is not an attack.")
                    cases.review(sensor.check_id,"Resolved","Live detection path verified automatically.")
                    sensor.checked=time.time()
                    live_models.ingest(event,sensor.check_id,True)
                    continue
                ident=cases.record("Suricata",severity,name,evidence,
                             "Check the originating sensor event and both assets. Verify the signature against expected traffic.",
                             f"eve:{src}:{dst}:{name}",event=(src,dst,at))
                live_models.ingest(event,ident)
            except (AttributeError,TypeError,ValueError,KeyError,RecursionError,OverflowError):
                self.invalid += 1
        if len(self.partial)>2**20:
            self.skip = True
            self.partial = b""
            self.invalid += 1
        return sensor.status()["mode"] if managed else "Listening"

def detect(points, destinations, streak):
    for key in set(streak) | set(destinations):
        count = len(destinations.get(key,()))
        if count < 40:
            streak.pop(key,None)
            continue
        streak[key] += 1
        if streak[key]>=2:
            name,pid = key
            cases.record("Host rule","Medium","Many simultaneous public peers",
                         f"{name} (PID {pid}) has {count} distinct public TCP peers. At least 40 in two consecutive samples.",
                         "Check whether this process normally connects to many services. Browsers and sync clients often do.",
                         f"peers:{key}")
    if len(points) >= 22:
        baseline = median(p["up"] for p in points[-42:-2])
        threshold = max(2_000_000,8*baseline)
        if min(p["up"] for p in points[-2:]) > threshold:
            cases.record("Host rule","Medium","Sustained upload spike",
                         f"Sent {points[-1]['up']/1e6:.2f} MB/s. Recent median {baseline/1e6:.2f} MB/s. "
                         f"Both latest readings exceeded {threshold/1e6:.2f} MB/s.",
                         "Compare with scheduled backups, file sharing and sync jobs. Check active processes before escalating.",
                         "upload")

def run():
    feed,streak = Feed(),Counter()
    last = None
    while True:
        start = time.monotonic()
        issues = []
        peers,listeners,dests = [],[],{}
        try:
            net = psutil.net_io_counters()
            if net is None:
                raise OSError("No network counters")
            if last:
                old,t = last
                elapsed = max(.01,start-t)
                if elapsed>INTERVAL*3:
                    with lock:
                        samples.clear()
                    streak.clear()
                else:
                    with lock:
                        samples.append(dict(at=time.time(),down=max(0,(net.bytes_recv-old.bytes_recv)/elapsed),
                                            up=max(0,(net.bytes_sent-old.bytes_sent)/elapsed)))
            last = net,start
        except Exception:
            last = None
            issues.append("Network counters unavailable")
            with lock:
                samples.clear()
        try:
            peers,listeners,dests = observe()
        except Exception:
            issues.append("TCP visibility limited. Check OS permissions.")
        try:
            detect(list(samples),dests,streak)
        except Exception:
            issues.append("Host detection unavailable")
            logging.exception("Host rules")
        try:
            mode = feed.read()
        except Exception:
            mode = "Unavailable"
            issues.append("Check the configured Suricata EVE file")
        with lock:
            state.update(connections=peers,listeners=listeners,issues=issues,eve=mode,
                         updated=time.time(),skipped=feed.invalid)
        time.sleep(max(.25,INTERVAL-(time.monotonic()-start)))
