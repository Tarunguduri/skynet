"""Background inference on Suricata EVE flow records and alert snapshots."""
from collections import deque,OrderedDict
from datetime import datetime
from functools import lru_cache
import ipaddress
import logging
import queue
import threading
import time
from uuid import uuid4
import cases
import config as C
import sensor

pending=queue.Queue(maxsize=4096)
recent=deque(maxlen=250)
linked=OrderedDict()
guard=threading.Lock()
stats=dict(processed=0,skipped=0,dropped=0,flagged=0,error="",last=0)
THRESHOLD=.95

@lru_cache(maxsize=1)
def models():
    import joblib
    from live_features import NAMES
    m=joblib.load(C.MODEL_DIR/"live.joblib")
    if m['features']!=NAMES:
        raise ValueError("Rebuild live models for this schema.")
    return m

def family(prob,labels,flag):
    if not flag:
        return dict(name="Normal",score=None)
    i=int(prob.argmax())
    return dict(name=str(labels[i]),score=round(float(prob[i]),4))

def explain_forest(x,forest,names):
    """Mean change in the positive class share at each tree split."""
    import numpy as np
    out=np.zeros((len(x),len(names)))
    for tree in forest.estimators_:
        t=tree.tree_
        values=t.value[:,0,:]
        score=values[:,1]/values.sum(axis=1)
        rows,nodes=tree.decision_path(x).nonzero()
        keep=t.children_left[nodes]!=-1
        parent=nodes[keep]
        child=nodes[np.flatnonzero(keep)+1]
        np.add.at(out,(rows[keep],t.feature[parent]),score[child]-score[parent])
    return out/len(forest.estimators_)

def ingest(event,ident=None,check=False):
    """Prefer complete flows. Alert snapshots can also be scored immediately."""
    try:
        key=str(event.get('flow_id',''))
        at=datetime.fromisoformat(event['timestamp']).timestamp() if event.get('timestamp') else time.time()
        if ident:
            link=(ident,cases.detail(ident)['seen'],check)
            if key:
                linked[key]=link
                if len(linked)>4096:
                    linked.popitem(last=False)
        else:
            link=linked.pop(key,None)
        flow=event.get('flow') or {}
        src,dst=[str(ipaddress.ip_address(event[k])) for k in ('src_ip','dest_ip')]
        proto=event['proto'].lower()
        if proto not in ('tcp','udp','icmp'):
            stats['skipped']+=1
            return
        counts=[int(flow[k]) for k in ("pkts_toserver","pkts_toclient","bytes_toserver","bytes_toclient")]
        if min(counts)<0 or max(counts)>2**53 or counts[0]+counts[1]==0:
            raise ValueError
        start=datetime.fromisoformat(flow['start']).timestamp()
        end=datetime.fromisoformat(flow['end']).timestamp() if 'end' in flow else at
        if end<start:
            raise ValueError
        marker=(link and link[2]) or (dst==sensor.DEST[0] and event.get('dest_port')==sensor.DEST[1])
        pending.put_nowait(dict(id=uuid4().hex,at=at,src=src,dst=dst,proto=proto,
                            kind="Sensor check" if marker else "Alert" if ident else "Flow",
                            dur=round(end-start,6),spkts=counts[0],dpkts=counts[1],
                            sbytes=counts[2],dbytes=counts[3],link=link))
    except queue.Full:
        stats["dropped"]+=1
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,OSError):
        stats['skipped']+=1

def process(batch):
    import numpy as np
    from live_features import project,predict_dl
    m=models()
    x=m["scaler"].transform(project({k:[r[k] for r in batch] for k in ('proto','dur','spkts','dpkts','sbytes','dbytes')}))
    scores={name:model.predict_proba(x)[:,1] for name,model in m["ml"].items()}
    scores.update({k:predict_dl(k,w,x) for k,w in m['dl'].items()})
    p=m['flow'].predict_proba(x)
    effects=explain_forest(x,m['ml']['Random Forest'],m['features'])
    for i,r in enumerate(batch):
        link=r.pop('link')
        values={name:round(float(v[i]),4) for name,v in scores.items()}
        mean=float(np.mean([v[i] for v in scores.values()]))
        flag=mean>THRESHOLD
        details=dict(scores=values,mean=round(mean,4),flag=flag,
                     family=family(p[i],m['flow'].classes_,flag),stage="alert snapshot" if r['kind']=='Alert' else "flow")
        details["forest_effects"]={m['features'][j]:round(float(effects[i,j]),4)
                                    for j in np.argsort(-np.abs(effects[i]))[:3]}
        if not flag:
            details['family']['name']="Unflagged"
        if not flag and r['kind']!='Sensor check':
            details["conditional_family"]=family(p[i],m['flow'].classes_,True)
        if r["kind"]=="Sensor check":
            details.update(family=dict(name="Known check",score=None),flag=False,stage="harmless marker")
        if link and (r['kind']=="Alert" or not cases.detail(link[0])["prediction"]):
            cases.attach(link[0],details,link[1])
        elif link and r['kind']=='Flow':
            # Keep the completed flow review distinct from an earlier alert snapshot.
            link=None
        r.update(prediction=details,case=link[0] if link else None)
        with guard:
            recent.appendleft(r)
            stats['processed']+=1
            stats['flagged']+=int(details["flag"])
            stats.update(error="",last=time.time())

def run():
    try:
        models()
    except Exception:
        logging.exception("Could not preload live models")
        stats.update(error="Could not load live models. Check live.joblib.")
    while True:
        batch=[pending.get()]
        time.sleep(.08)
        while len(batch)<256:
            try:
                batch.append(pending.get_nowait())
            except queue.Empty:
                break
        try:
            process(batch)
        except Exception:
            logging.exception("Live inference failed")
            stats.update(error="Live model unavailable. Check live.joblib and the server log.")
            stats['dropped']+=len(batch)
            time.sleep(2)

def snapshot():
    with guard:
        return dict(stats,backlog=pending.qsize(),rows=list(recent)[:25],threshold=THRESHOLD)

def review(token):
    with guard:
        row=next((r for r in recent if r["id"]==token),None)
        if not row:
            raise ValueError("Observation expired. Select a recent flow.")
        if row["case"]:
            return row["case"]
        pred=row["prediction"]
        evidence=(f"{row['src']} → {row['dst']} • {row['proto']} • {row['dur']} seconds • "
                  f"Packets {row['spkts']} / {row['dpkts']} • Bytes {row['sbytes']} / {row['dbytes']} • "
                  f"Observed {datetime.fromtimestamp(row['at']).isoformat(timespec='seconds')}")
        ident=cases.record("Flow review","Medium" if pred["flag"] else "Low",
                     f"Flow review · {pred['family']['name']}",evidence,
                     "Compare endpoint records and sensor signatures. Model votes alone cannot confirm an attack.")
        cases.attach(ident,pred,cases.detail(ident)['seen'])
        row["case"]=ident
        return ident
