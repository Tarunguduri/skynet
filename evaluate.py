"""Evaluation module."""
import time
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.metrics import (accuracy_score, precision_score, recall_score, f1_score,
                             confusion_matrix, roc_auc_score)
import config as C


def metrics(name, y_true, y_pred, y_prob=None, train_time=None, pred_time=None):
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    row = {
        "Model": name,
        "Accuracy": accuracy_score(y_true, y_pred),
        "Precision": precision_score(y_true, y_pred, zero_division=0),
        "Recall": recall_score(y_true, y_pred, zero_division=0),
        "F1": f1_score(y_true, y_pred, zero_division=0),
        "FPR": fp / (fp + tn) if (fp + tn) else 0.0,
        "ROC_AUC": roc_auc_score(y_true, y_prob) if y_prob is not None else np.nan,
        "Train_s": train_time, "Predict_s": pred_time,
    }
    C.RESULT_DIR.mkdir(exist_ok=True)
    cm = confusion_matrix(y_true, y_pred)
    plt.figure(figsize=(4, 3.4))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
                xticklabels=["Normal", "Attack"], yticklabels=["Normal", "Attack"])
    plt.title(f"Confusion Matrix - {name}"); plt.ylabel("Actual"); plt.xlabel("Predicted")
    plt.tight_layout(); plt.savefig(C.RESULT_DIR / f"cm_{name.replace(' ', '_')}.png", dpi=150); plt.close()
    return row


def save_comparison(rows):
    df = pd.DataFrame(rows).round(4)
    df.to_csv(C.RESULT_DIR / "model_comparison.csv", index=False)
    ax = df.set_index("Model")[["Accuracy", "Precision", "Recall", "F1"]].plot.bar(figsize=(8, 4), ylim=(0, 1.05))
    ax.set_title("Model Comparison"); plt.xticks(rotation=30, ha="right"); plt.tight_layout()
    plt.savefig(C.RESULT_DIR / "model_comparison.png", dpi=150); plt.close()
    return df
