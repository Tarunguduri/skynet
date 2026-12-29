"""Train the EVE-compatible models separately from the original 42-column experiment."""
import os
os.environ.update(TF_NUM_INTRAOP_THREADS="2",TF_NUM_INTEROP_THREADS="1",OMP_NUM_THREADS="2",OPENBLAS_NUM_THREADS="1")
import json
import joblib
import numpy as np
from sklearn.metrics import classification_report, f1_score, recall_score, confusion_matrix
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from data_prep import load_raw
from train_models import build_ml_models,build_mlp
from live_features import project, NAMES
import config as C

def train():
    train,test=load_raw()
    scaler=StandardScaler()
    x=scaler.fit_transform(project(train))
    z=scaler.transform(project(test))
    y=train.label.to_numpy()
    truth=test.label.to_numpy()
    out={"scaler":scaler,"features":NAMES,"ml":{},"dl":{}}
    report=dict(training=len(x),test=len(z),binary={})
    def measure(name,p):
        pred=p>.5
        tn,fp,fn,tp=confusion_matrix(truth,pred).ravel()
        report["binary"][name]={"F1":float(f1_score(truth,pred)),"Recall":float(recall_score(truth,pred)),"FPR":float(fp/(fp+tn))}
        print(name,report["binary"][name],flush=True)
    for name,model in build_ml_models().items():
        if name=="Random Forest":
            model.set_params(n_estimators=80,max_depth=16,min_samples_leaf=4,n_jobs=3)
        model.fit(x,y)
        measure(name,model.predict_proba(z)[:,1])
        if name=="Random Forest":
            model.n_jobs=1
        out["ml"][name]=model
    for key,features,evaluation in [('flow',x,z),('csv',train,test)]:
        if key=="csv":
            pre=joblib.load(C.MODEL_DIR/'preprocessor.joblib')
            def transform(frame):
                f=frame.loc[:,pre['columns']].copy()
                cats=pre['cat_cols']
                f[cats]=pre['encoder'].transform(f[cats].astype(str))
                return pre['scaler'].transform(f)
            features,evaluation=transform(features),transform(evaluation)
        classifier=RandomForestClassifier(n_estimators=72,max_depth=16,min_samples_leaf=3,n_jobs=3,random_state=42)
        classifier.fit(features[y==1],train.attack_cat[y==1])
        pred=classifier.predict(evaluation[truth==1])
        report[key]=classification_report(test.attack_cat[truth==1],pred,zero_division=0,output_dict=True)
        print(key,"family macro F1",report[key]["macro avg"]["f1-score"],flush=True)
        classifier.n_jobs=1
        out[key]=classifier
    import tensorflow as tf
    tf.keras.utils.set_random_seed(42)
    a,b,c,d=train_test_split(x.astype("float32"),y,test_size=.1,stratify=y,random_state=42)
    for kind,name in [("mlp","Deep MLP"),("cnn1d","1D-CNN")]:
        def shape(v):
            return v[...,None] if kind=="cnn1d" else v
        m=build_mlp(x.shape[1],kind)
        m.fit(shape(a),c,validation_data=(shape(b),d),batch_size=512,epochs=12,verbose=2,
            callbacks=[tf.keras.callbacks.EarlyStopping(patience=2,restore_best_weights=True)])
        m.save(C.MODEL_DIR/("Live_"+kind+".keras"))
        out["dl"][name]=m.get_weights()
        measure(name,m.predict(shape(z.astype("float32")),batch_size=1024,verbose=0).ravel())
    joblib.dump(out,C.MODEL_DIR/'live.joblib',compress=2)
    (C.RESULT_DIR/'live_metrics.json').write_text(json.dumps(report,indent=2))
    from evaluate_live import evaluate
    evaluate()
if __name__=="__main__":
    train()
