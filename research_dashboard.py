"""Streamlit dashboard:  streamlit run app.py"""
import joblib
import pandas as pd
import streamlit as st
import config as C
from data_prep import load_raw, raw_dataset_available
from explain import explain_record
from genai_analysis import generate_summary

st.set_page_config(page_title="Cyber Attack Prediction", layout="wide")
st.title("Cyber Attack Prediction & Intelligent Threat Analysis")

tab1, tab2 = st.tabs(["Model Comparison", "Analyse Traffic Records"])

with tab1:
    f = C.RESULT_DIR / "model_comparison.csv"
    if f.exists():
        st.dataframe(pd.read_csv(f), use_container_width=True)
        for img in ["model_comparison.png", "feature_importance.png", "shap_summary.png"]:
            if (C.RESULT_DIR / img).exists():
                st.image(str(C.RESULT_DIR / img))
    else:
        st.info("Run `python train_models.py` first.")

with tab2:
    up = st.file_uploader("Upload CSV of traffic records (same columns as UNSW-NB15)", type="csv")
    pre_f, rf_f = C.MODEL_DIR / "preprocessor.joblib", C.MODEL_DIR / "Random_Forest.joblib"
    if not (pre_f.exists() and rf_f.exists()):
        st.warning("Train the models first.")
    else:
        pre, rf = joblib.load(pre_f), joblib.load(rf_f)
        if up:
            raw = pd.read_csv(up)
        else:
            raw = load_raw(demo=not raw_dataset_available())[1].head(200)
            st.caption("No upload - showing sample records.")
        feats = raw.drop(columns=[c for c in C.DROP_COLS if c in raw.columns]).copy()
        feats[pre["cat_cols"]] = pre["encoder"].transform(feats[pre["cat_cols"]].astype(str))
        X = pd.DataFrame(pre["scaler"].transform(feats[pre["columns"]]), columns=pre["columns"])
        prob = rf.predict_proba(X)[:, 1]
        out = raw.copy(); out["attack_probability"] = prob
        out["prediction"] = pd.Series(prob > 0.5).map({True: "ATTACK", False: "NORMAL"})
        st.dataframe(out.sort_values("attack_probability", ascending=False).head(50), use_container_width=True)
        i = st.number_input("Record index to explain", 0, len(X) - 1, int(prob.argmax()))
        if st.button("Generate threat analysis"):
            top = explain_record(rf, X.iloc[[i]])
            confidence = prob[i] if prob[i] > .5 else 1 - prob[i]
            text, src = generate_summary(int(prob[i] > .5), float(confidence), top)
            st.markdown(text); st.caption(f"Generated via: {src}")
