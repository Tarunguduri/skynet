"""Passive Windows network status and alert attribution. Never contacts other hosts."""
import csv
from datetime import datetime
import io
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import time
import logging
import cases

# Only read local OS tables. Do not resolve names or request neighbor discovery.
QUERY = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
    Sort-Object -Property @{Expression={$_.RouteMetric + $_.InterfaceMetric}})
$profiles = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)
$ips = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.AddressState -eq 'Preferred' -and $_.IPAddress -ne '127.0.0.1' })
$neighbors = @(Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -in 'Reachable','Stale','Probe','Delay' })
$items = @(foreach ($addr in $ips) {
    $idx = $addr.InterfaceIndex
    $route = $routes | Where-Object InterfaceIndex -eq $idx | Select-Object -First 1
    $profile = $profiles | Where-Object InterfaceIndex -eq $idx | Select-Object -First 1
    if (!$route -and !$profile) { continue }
    $entries = @($neighbors | Where-Object InterfaceIndex -eq $idx | ForEach-Object {
        @{ip=$_.IPAddress; state=[string]$_.State}
    })
    @{adapter=$addr.InterfaceAlias; ip=$addr.IPAddress; prefix=$addr.PrefixLength;
      gateway=$route.NextHop; network=$profile.Name; connectivity=[string]$profile.IPv4Connectivity;
      peers=$entries}
})
ConvertTo-Json -InputObject $items -Depth 5 -Compress
"""
local = dict(updated=0,adapters=[],warning="Reading Windows network status…")

def collect():
    shell=Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
    result=subprocess.run([str(shell),'-NoProfile','-NonInteractive','-Command',QUERY],
                          capture_output=True,timeout=20,check=True,creationflags=subprocess.CREATE_NO_WINDOW)
    adapters=json.loads(result.stdout.decode('utf-8-sig'))
    for item in adapters:
        net=ipaddress.ip_interface(f"{item['ip']}/{item['prefix']}").network
        item['subnet']=str(net)
        item['peers']=[p for p in item['peers'] if ipaddress.ip_address(p['ip']) in net
                       and p['ip'] not in (item['ip'],item['gateway'],str(net.broadcast_address))]
    return adapters

def run():
    global local
    while True:
        try:
            adapters=collect()
            local=dict(updated=time.time(),adapters=adapters,warning="" if adapters else "No active IPv4 network profile found.")
        except Exception:
            logging.exception("Windows network profile unavailable")
            local=dict(updated=0,adapters=[],warning="Windows adapter data unavailable. Inventory and sensor reviews still work.")
        time.sleep(30)

def parse_inventory(raw):
    if len(raw)>2_000_000:
        raise ValueError("Inventory limit is 2 MB.")
    try:
        reader=csv.DictReader(io.StringIO(raw.decode("utf-8-sig"),newline=""))
        result={}
        for n,row in enumerate(reader,2):
            fields={k.strip().lower().replace(" ","_"):(v or "").strip() for k,v in row.items() if k}
            addr=str(ipaddress.ip_address(fields.get("ip") or fields.get("ip_address","")))
            name=fields.get("device") or fields.get("hostname") or fields.get("device_name")
            location=fields.get("room") or fields.get("location") or "—"
            if not name or max(len(name),len(location))>96 or addr in result or n>10001:
                raise ValueError
            result[addr]=(name,location)
    except (csv.Error,ValueError,UnicodeError) as error:
        raise ValueError("Use UTF-8 CSV with unique IPs, device names and optional room. Maximum 10,000 rows.") from error
    if not result:
        raise ValueError("Inventory is empty.")
    return result

def replace_inventory(raw):
    rows=parse_inventory(raw) if raw is not None else {}
    now=time.time()
    with cases.db() as db:
        db.execute("DELETE FROM inventory")
        db.executemany("INSERT INTO inventory VALUES(?,?,?,?)",[(ip,*pair,now) for ip,pair in rows.items()])

def summary(demo=False):
    now=time.time()
    if demo:
        devices={f"192.0.2.{n}":(f"LAB-{n}","Room 204",now-120) for n in range(11,16)}
        events=[("192.0.2.12",f"192.0.2.{n}",now-60+i*4,None,"Example repeated policy alert","Medium")
                for i,n in enumerate([11,13,11,14,11,13])]
    else:
        with cases.db() as db:
            devices={r['ip']:(r['name'],r['room'],r['imported']) for r in db.execute("SELECT * FROM inventory")}
            events=db.execute("""SELECT e.src,e.dst,e.at,c.id,c.title,c.priority FROM events e
                JOIN cases c ON c.id=e.case_id WHERE e.at BETWEEN ? AND ? ORDER BY e.at""",(now-86400,now)).fetchall()
    counts={}
    for src,dst,at,ident,title,priority in events:
        for addr,role,other in [(src,'source',dst),(dst,'destination',src)]:
            entry=counts.setdefault(addr,dict(source=0,destination=0,targets=set(),recent=[]))
            entry[role]+=1
            if role=='source':
                entry['targets'].add(other)
            entry['recent'].append(dict(at=at,case=ident,title=title,priority=priority,role=role,other=other))
    rows=[]
    for addr in set(devices)|set(counts):
        stat=counts.get(addr,dict(source=0,destination=0,targets=set(),recent=[]))
        name,room,_=devices.get(addr,("Unmatched","—",0))
        rows.append(dict(ip=addr,name=name,room=room,known=addr in devices,source=stat['source'],
                         destination=stat['destination'],targets=len(stat['targets']),recent=stat['recent'][-10:][::-1]))
    rows.sort(key=lambda r:(not r['known'],-r['source'],-r['targets'],-r['destination'],r['name'],r['ip']))
    return dict(demo=demo,rows=rows,imported=next(iter(devices.values()))[2] if devices else 0,
                count=len(devices),alerts=len(events),matched=sum(r['known'] and bool(r['recent']) for r in rows))
