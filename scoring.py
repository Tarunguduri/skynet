"""Separate offline UNSW-NB15 analysis. No labels or IDs are used as features."""
from functools import lru_cache
from io import BytesIO
from threading import Lock
from uuid import uuid4
import time
import config as C
import cases
import live_models

guard = Lock()
cache = {}

@lru_cache(maxsize=1)
def artifacts():
    import joblib
    pre = joblib.load(C.MODEL_DIR / "preprocessor.joblib")
    forest = joblib.load(C.MODEL_DIR / "Random_Forest.joblib")
    forest.n_jobs = 2
    return pre,forest

def score(upload):
    import pandas as pd
    import numpy as np
    with guard:
        pre,forest = artifacts()
        if upload is None:
            raw = pd.read_csv(C.DATA_DIR / "sample.csv")
        else:
            raw = pd.read_csv(BytesIO(upload),nrows=100001,encoding="utf-8-sig")
        if not 1<=len(raw)<=100000:
            raise ValueError("Choose a CSV with 1 to 100,000 data rows.")
        cols,cat = pre["columns"],pre["cat_cols"]
        missing = [x for x in cols if x not in raw]
        if missing:
            raise ValueError("Missing UNSW-NB15 columns including " + ", ".join(missing[:6]))
        fields = raw[cols].copy()
        if fields.isna().any().any():
            raise ValueError("Fill missing feature values before scoring.")
        numeric = [x for x in cols if x not in cat]
        fields[numeric] = fields[numeric].apply(pd.to_numeric,errors="coerce")
        if not np.isfinite(fields[numeric].to_numpy(dtype=float)).all():
            raise ValueError("Numeric features must contain finite numbers.")
        encoded = pre["encoder"].transform(fields[cat].astype(str))
        unknown = int((encoded==-1).any(axis=1).sum())
        fields[cat] = encoded
        x = pd.DataFrame(pre["scaler"].transform(fields),columns=cols)
        scores = forest.predict_proba(x)[:,1]
        families=live_models.models()['csv']
        family_probs=families.predict_proba(x.to_numpy())
        predictions=[live_models.family(p,families.classes_,score>.5) for p,score in zip(family_probs,scores)]
        token = uuid4().hex
        cache.clear()
        cache.update(token=token,x=x,prob=scores,sample=upload is None,at=time.monotonic(),families=predictions)
        rows = [dict(row=int(i)+1,score=round(float(scores[i]),6),family=predictions[i],
                     **{k:str(raw[k].iat[i])[:40] for k in cat})
                for i in np.argsort(-scores,kind="stable")[:100]]
        from collections import Counter
        return dict(token=token,total=len(x),flagged=int((scores>.5).sum()),unknown=unknown,rows=rows,
                    counts=dict(Counter(f['name'] for f in predictions)))

def open_case(token,row):
    from explain import explain_record
    from genai_analysis import generate_summary
    with guard:
        if not token or cache.get("token")!=token or time.monotonic()-cache["at"]>1800:
            raise ValueError("This batch expired. Score it again.")
        if not isinstance(row,int) or not 1<=row<=len(cache["x"]):
            raise ValueError("Select a valid row.")
        p = float(cache["prob"][row-1])
        top = explain_record(artifacts()[1],cache["x"].iloc[[row-1]])
        label = int(p>.5)
        summary,_ = generate_summary(label,p if label else 1-p,top,offline=True)
        source = "Sample CSV" if cache["sample"] else "Uploaded CSV"
        family=cache["families"][row-1]
        ident=cases.record(source,"Medium" if label else "Low",f"Row {row} · {family['name']} · Random Forest {p:.1%}",
                            summary.replace("**",""),"Check the source record in context. SHAP values describe model behavior, not causation.",
                            token+str(row))
        cases.attach(ident,dict(family=family,flag=bool(label),scores={"Random Forest":p},mean=p,stage="42-feature CSV"),cases.detail(ident)['seen'])
        return ident
