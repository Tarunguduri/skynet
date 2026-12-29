"""Reproduce the flow ensemble's benchmark and end-to-end family results."""
import os
os.environ.update(OPENBLAS_NUM_THREADS="1",OMP_NUM_THREADS="1")
import json
import numpy as np
from sklearn.metrics import classification_report,confusion_matrix,f1_score,recall_score
import config as C
from live_models import models,THRESHOLD
from live_features import project,predict_dl
from data_prep import load_raw

def evaluate():
    m=models()
    _,data=load_raw()
    path=C.RESULT_DIR/'live_metrics.json'
    report=json.loads(path.read_text())
    # Live capture is restricted to recognized TCP, UDP and ICMP.
    data=data[data.proto.isin(['tcp','udp','icmp'])]
    y=data.label.to_numpy()
    x=m['scaler'].transform(project(data))
    scores=[clf.predict_proba(x)[:,1] for clf in m['ml'].values()]
    for name,weights in m['dl'].items():
        scores.append(np.concatenate([predict_dl(name,weights,x[i:i+1024]) for i in range(0,len(x),1024)]))
    pred=np.mean(scores,axis=0)>THRESHOLD
    report['threshold']=THRESHOLD
    tn,fp,fn,tp=confusion_matrix(y,pred).ravel()
    report["eligible"]=dict(rows=len(y),F1=float(f1_score(y,pred)),FPR=float(fp/(fp+tn)),Recall=float(recall_score(y,pred)))
    families=np.where(pred,m['flow'].predict(x),"Normal")
    report['pipeline']=classification_report(data.attack_cat,families,output_dict=True,zero_division=0)
    path.write_text(json.dumps(report,indent=2))
    print(report['eligible'],report['pipeline']['macro avg'])

if __name__=='__main__':
    evaluate()
