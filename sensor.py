"""Local Windows Suricata lifecycle. No firewall changes or packet blocking."""
from pathlib import Path
import os
import re
import socket
import subprocess
import tarfile
import time
import sys
import threading
import psutil
import cases

ROOT = cases.HOME_DIR
BIN = ROOT / "oisf/PFiles/Suricata"
EXE = BIN / "suricata.exe"
LOG = ROOT / "sensor"
EVE = LOG / "eve.json"
CONFIG = LOG / "skynet.yaml"
RULES = LOG / "skynet.rules"
SID = 9900101
DEMO = b"SKYNET-LIVE-CHECK-V1"
DEST = ("192.0.2.123",55001)
PROC = None
address = None
last_sent = 0
started = checked = heartbeat = requested = 0
packets = loaded = check_id = 0
job = None
mutex = threading.RLock()
enabled = False

def own_process(proc):
    """End this child if Windows closes the Skynet terminal unexpectedly."""
    import ctypes as c
    from ctypes import wintypes as w
    global job
    kernel=c.WinDLL("kernel32",use_last_error=True)
    kernel.CreateJobObjectW.restype=w.HANDLE
    kernel.SetInformationJobObject.argtypes=[w.HANDLE,c.c_int,c.c_void_p,w.DWORD]
    kernel.AssignProcessToJobObject.argtypes=[w.HANDLE,w.HANDLE]
    if not job:
        handle=kernel.CreateJobObjectW(None,None)
        # JOBOBJECT_EXTENDED_LIMIT_INFORMATION for 64-bit Windows, KILL_ON_JOB_CLOSE
        info=c.create_string_buffer(144)
        w.DWORD.from_buffer(info,16).value=0x2000
        if not handle or not kernel.SetInformationJobObject(handle,9,c.byref(info),len(info)):
            raise c.WinError(c.get_last_error())
        job=handle
    if not kernel.AssignProcessToJobObject(job,int(proc._handle)):
        raise c.WinError(c.get_last_error())

def observe_stats(event):
    global packets,loaded,heartbeat
    stats=event["stats"]
    packets=stats["decoder"]["pkts"]
    loaded=stats["detect"]["engines"][0]["rules_loaded"]
    heartbeat=time.time()

def status():
    now=time.time()
    mode="Stopped"
    if PROC is not None:
        if PROC.poll() is not None:
            mode="Failed"
        elif not heartbeat:
            mode="Starting" if now-started<120 else "No data"
        elif now-heartbeat>22:
            mode="Stale"
        else:
            mode="Capturing"
    return dict(mode=mode,packets=packets,rules=loaded,checked=checked,requested=requested,
                check_id=check_id,adapter=os.getenv("SKYNET_ADAPTER","WiFi"))

def command(*args):
    env = os.environ.copy()
    env["PATH"] = str(Path(os.environ["SystemRoot"])/"System32/Npcap")+os.pathsep+env["PATH"]
    return dict(args=[str(EXE),"-c",str(CONFIG),"-l",str(LOG),"-S",str(RULES),*args],
                cwd=BIN, env=env, creationflags=subprocess.CREATE_NO_WINDOW)

def configure():
    LOG.mkdir(parents=True,exist_ok=True)
    text = (BIN / "suricata.yaml").read_text(encoding="utf-8")
    text = text.replace(r"C:\\Program Files\\Suricata",BIN.as_posix()).replace("\\\\","/")
    text = re.sub(r"(?ms)^outputs:.*?^heartbeat:", """outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      community-id: false
      buffer-size: 0
      types:
        - alert:
            payload: no
            packet: no
            metadata:
              app-layer: false
              flow: true
              rule:
                metadata: false
                raw: false
        - flow
        - stats:
            totals: yes
            threads: no
heartbeat:""",text)
    text = re.sub(r"(?ms)^pcap:.*?^pcap-file:", """pcap:
  - interface: default
    promisc: no
    checksum-checks: auto
pcap-file:""",text)
    text = re.sub(r"(?m)^default-log-dir:.*","default-log-dir: "+LOG.as_posix(),text)
    (LOG/"threshold.config").touch()
    text = re.sub(r"(?m)^# threshold-file:.*","threshold-file: "+(LOG/"threshold.config").as_posix(),text)
    text = re.sub(r"(?m)^  interval: 8\b","  interval: 5",text)
    CONFIG.write_text(text,encoding="utf-8")
    wanted = ["emerging-malware","emerging-phishing","emerging-coinminer","emerging-worm","emerging-dos","emerging-current_events"]
    with tarfile.open(ROOT/"et-open.tar.gz") as bundle, RULES.open("wb") as out:
        out.write(f'alert udp any any -> {DEST[0]} {DEST[1]} (msg:"SKYNET harmless live sensor check"; content:"{DEMO.decode()}"; priority:3; sid:{SID}; rev:1;)\n'.encode())
        for category in wanted:
            member = bundle.extractfile("rules/"+category+".rules")
            for line in member:
                if line.startswith(b"alert "):
                    out.write(line.rstrip()+b"\n")
        for item in bundle:
            if item.name.endswith(".rules") and item.name not in ["rules/"+c+".rules" for c in wanted] and "deleted" not in item.name and "retired" not in item.name:
                for line in bundle.extractfile(item):
                    if line.startswith(b"alert ") and b"flowbits:set," in line:
                        out.write(line.rstrip()+b"\n")
        for name in ["dns-events","tls-events","smb-events","http-events"]:
            out.write((BIN/"rules"/(name+".rules")).read_bytes()+b"\n")
    with (LOG/"validation.log").open("wb") as f:
        return subprocess.run(**command("-T","--init-errors-fatal"),stdout=f,stderr=subprocess.STDOUT).returncode

def wifi():
    key = os.getenv("SKYNET_ADAPTER","WiFi")
    normal = lambda x: x.replace("-","").replace(" ","").lower()
    for name,addresses in psutil.net_if_addrs().items():
        if normal(name)==normal(key) and psutil.net_if_stats()[name].isup:
            for a in addresses:
                if a.family==socket.AF_INET and not a.address.startswith("169.254."):
                    return a.address
    return None

def start():
    global PROC,address,heartbeat,started,packets,loaded,checked,requested,check_id,enabled
    with mutex:
        enabled=True
        if PROC is not None and PROC.poll() is None:
            return
        address = wifi()
        if not address:
            raise ValueError("Connect the WiFi adapter and retry.")
        if not CONFIG.is_file() or not EXE.is_file():
            raise ValueError("Local Suricata installation unavailable.")
        EVE.touch(exist_ok=True)
        started=time.time()
        heartbeat=packets=loaded=checked=requested=check_id=0
        with (LOG/"engine.log").open("wb") as f:
            PROC = subprocess.Popen(**command("-i",address,"--runmode","single"),stdout=f,stderr=subprocess.STDOUT)
            try:
                own_process(PROC)
            except OSError:
                PROC.terminate()
                raise

def stop():
    global PROC,enabled
    with mutex:
        enabled=False
        if PROC is not None and PROC.poll() is None:
            PROC.terminate()
            PROC.wait(timeout=8)
        PROC = None

def recover():
    """Rebind after Wi-Fi changes, without overriding a manual stop."""
    import logging
    retry_after=0
    while True:
        time.sleep(8)
        try:
            with mutex:
                if not enabled or time.monotonic()<retry_after:
                    continue
                current=wifi()
                if not current:
                    continue
                if address==current and status()["mode"] in ("Starting","Capturing"):
                    continue
                retry_after=time.monotonic()+60
                if PROC is not None and PROC.poll() is None:
                    PROC.terminate()
                    PROC.wait(timeout=8)
                start()
        except (ValueError,OSError,subprocess.TimeoutExpired):
            logging.exception("Could not restart Wi-Fi sensor")

def trigger():
    global last_sent,requested
    with mutex:
        if PROC is None or PROC.poll() is not None or not address or wifi()!=address:
            raise ValueError("Start the Wi-Fi sensor first. Restart it after changing networks.")
        if time.monotonic()-last_sent<5:
            raise ValueError("Wait five seconds before another check.")
        if status()["mode"]!="Capturing":
            raise ValueError("Wait for the capture heartbeat before running a check.")
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as client:
            client.bind((address,0))
            client.setsockopt(socket.IPPROTO_IP,socket.IP_TTL,1)
            sent=time.time()
            client.sendto(DEMO,DEST)
            requested=sent
        last_sent=time.monotonic()

if __name__=="__main__":
    sys.exit(configure())
