"""ML + DL prediction modules, evaluation, and comparison."""
import argparse, time
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.svm import LinearSVC
from sklearn.calibration import CalibratedClassifierCV
from sklearn.linear_model import LogisticRegression
import config as C
from data_prep import preprocess
from evaluate import metrics, save_comparison


def build_ml_models():
    return {
        "Logistic Regression": LogisticRegression(max_iter=1000, random_state=C.RANDOM_STATE),
        "Decision Tree": DecisionTreeClassifier(max_depth=15, random_state=C.RANDOM_STATE),
        "Random Forest": RandomForestClassifier(n_estimators=200, n_jobs=-1, random_state=C.RANDOM_STATE),
        # LinearSVC is far faster than kernel SVC on 175k rows; calibrated to give probabilities
        "SVM (Linear)": CalibratedClassifierCV(LinearSVC(random_state=C.RANDOM_STATE), cv=3),
    }


def build_mlp(n_features, kind="mlp"):
    from tensorflow import keras
    from tensorflow.keras import layers
    if kind == "mlp":
        m = keras.Sequential([
            layers.Input((n_features,)),
            layers.Dense(128, activation="relu"), layers.Dropout(0.3),
            layers.Dense(64, activation="relu"), layers.Dropout(0.3),
            layers.Dense(1, activation="sigmoid")])
    else:  # "cnn1d": treat features as a 1-D sequence
        m = keras.Sequential([
            layers.Input((n_features, 1)),
            layers.Conv1D(32, 3, activation="relu"), layers.MaxPooling1D(2),
            layers.Conv1D(64, 3, activation="relu"), layers.GlobalMaxPooling1D(),
            layers.Dense(64, activation="relu"), layers.Dropout(0.3),
            layers.Dense(1, activation="sigmoid")])
    m.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])
    return m


def main(demo=False, skip_dl=False, epochs=15):
    X_tr, X_te, y_tr, y_te = preprocess(demo)
    print(f"Train {X_tr.shape}, Test {X_te.shape}, attack ratio {y_tr.mean():.2f}")
    rows = []

    for name, model in build_ml_models().items():
        t0 = time.time(); model.fit(X_tr, y_tr); tt = time.time() - t0
        t0 = time.time(); pred = model.predict(X_te); pt = time.time() - t0
        prob = model.predict_proba(X_te)[:, 1]
        rows.append(metrics(name, y_te, pred, prob, tt, pt))
        joblib.dump(model, C.MODEL_DIR / f"{name.replace(' ', '_').replace('(', '').replace(')', '')}.joblib")
        print(f"[ML] {name}: F1={rows[-1]['F1']:.4f}")

    if not skip_dl:
        from tensorflow import keras
        for kind, name in [("mlp", "Deep MLP"), ("cnn1d", "1D-CNN")]:
            Xa, Xb = X_tr.values.astype("float32"), X_te.values.astype("float32")
            if kind == "cnn1d":
                Xa, Xb = Xa[..., None], Xb[..., None]
            m = build_mlp(X_tr.shape[1], kind)
            t0 = time.time()
            m.fit(Xa, y_tr, epochs=epochs, batch_size=256, validation_split=0.1, verbose=0,
                  callbacks=[keras.callbacks.EarlyStopping(patience=3, restore_best_weights=True)])
            tt = time.time() - t0
            t0 = time.time(); prob = m.predict(Xb, verbose=0).ravel(); pt = time.time() - t0
            rows.append(metrics(name, y_te, (prob > 0.5).astype(int), prob, tt, pt))
            m.save(C.MODEL_DIR / f"{name.replace(' ', '_')}.keras")
            print(f"[DL] {name}: F1={rows[-1]['F1']:.4f}")

    print(save_comparison(rows).to_string(index=False))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--demo", action="store_true", help="use synthetic data")
    ap.add_argument("--skip-dl", action="store_true")
    ap.add_argument("--epochs", type=int, default=15)
    a = ap.parse_args()
    main(a.demo, a.skip_dl, a.epochs)
