"""Explainable AI module: global feature importance (RF) + local SHAP explanation."""
import joblib
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import config as C
from data_prep import preprocess


def global_importance(demo=False, top=15):
    X_tr, X_te, y_tr, y_te = preprocess(demo)
    rf = joblib.load(C.MODEL_DIR / "Random_Forest.joblib")
    imp = sorted(zip(X_tr.columns, rf.feature_importances_), key=lambda t: -t[1])[:top]
    plt.figure(figsize=(7, 4.5))
    plt.barh([n for n, _ in imp][::-1], [v for _, v in imp][::-1])
    plt.title("Top Features - Random Forest"); plt.tight_layout()
    plt.savefig(C.RESULT_DIR / "feature_importance.png", dpi=150); plt.close()
    return imp


def shap_summary(demo=False, n=100):
    import shap
    X_tr, X_te, _, _ = preprocess(demo)
    rf = joblib.load(C.MODEL_DIR / "Random_Forest.joblib")
    sample = X_te.sample(min(n, len(X_te)), random_state=C.RANDOM_STATE)
    sv = shap.TreeExplainer(rf).shap_values(sample)
    sv = sv[1] if isinstance(sv, list) else (sv[..., 1] if sv.ndim == 3 else sv)
    shap.summary_plot(sv, sample, show=False)
    plt.tight_layout(); plt.savefig(C.RESULT_DIR / "shap_summary.png", dpi=150); plt.close()


def explain_record(model, row_df, top=5):
    """Top contributing features for ONE record (SHAP). Returns list of (feature, value, shap)."""
    import shap
    sv = shap.TreeExplainer(model).shap_values(row_df)
    sv = sv[1] if isinstance(sv, list) else (sv[..., 1] if sv.ndim == 3 else sv)
    contrib = sv[0]
    idx = np.argsort(-np.abs(contrib))[:top]
    return [(row_df.columns[i], float(row_df.iloc[0, i]), float(contrib[i])) for i in idx]


if __name__ == "__main__":
    import sys
    demo = "--demo" in sys.argv
    print(global_importance(demo))
    shap_summary(demo)
