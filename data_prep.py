"""Data input + preprocessing + feature processing modules."""
import numpy as np
import pandas as pd
import joblib
from sklearn.preprocessing import StandardScaler, OrdinalEncoder
from sklearn.model_selection import train_test_split
import config as C


def make_demo_data(n=6000, seed=C.RANDOM_STATE):
    """Synthetic UNSW-NB15-like data so the pipeline can be tested without the real dataset."""
    rng = np.random.default_rng(seed)
    y = rng.binomial(1, 0.4, n)
    df = pd.DataFrame({
        "id": np.arange(n),
        "dur": rng.exponential(1.0, n) * np.where(y, 0.4, 1.0),
        "proto": rng.choice(["tcp", "udp", "icmp"], n, p=[.6, .3, .1]),
        "service": rng.choice(["http", "dns", "ftp", "-"], n),
        "state": rng.choice(["FIN", "CON", "INT"], n),
        "spkts": rng.poisson(np.where(y, 40, 10)),
        "dpkts": rng.poisson(np.where(y, 3, 12)),
        "sbytes": rng.poisson(np.where(y, 4000, 900)),
        "dbytes": rng.poisson(np.where(y, 200, 1500)),
        "rate": rng.exponential(np.where(y, 900, 150)),
        "sttl": rng.choice([31, 62, 254], n),
        "ct_srv_src": rng.poisson(np.where(y, 20, 5)),
    })
    df["label"] = y
    df["attack_cat"] = np.where(y == 1, rng.choice(["DoS", "Exploits", "Fuzzers"], n), "Normal")
    return df


def _find_dataset_files():
    """Find the official train/test CSV pair, including in an extracted subfolder."""
    expected = (C.TRAIN_CSV, C.TEST_CSV)
    if all(path.is_file() for path in expected):
        return expected

    # Some project archives place the CSVs in a sibling folder instead of data/.
    matches = []
    for folder in C.ROOT.iterdir():
        if not folder.is_dir() or folder == C.DATA_DIR:
            continue
        pair = (folder / C.TRAIN_CSV.name, folder / C.TEST_CSV.name)
        if all(path.is_file() for path in pair):
            matches.append(pair)

    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        locations = ", ".join(str(pair[0].parent) for pair in matches)
        raise FileNotFoundError(
            "Found multiple UNSW-NB15 train/test CSV pairs. Keep one pair in "
            f"{C.DATA_DIR} or remove the duplicates. Found: {locations}"
        )

    return expected


def raw_dataset_available():
    """Return whether both official partition files can be loaded."""
    return all(path.is_file() for path in _find_dataset_files())


def load_raw(demo=False):
    if demo:
        df = make_demo_data()
        tr, te = train_test_split(df, test_size=0.25, stratify=df[C.LABEL_COL], random_state=C.RANDOM_STATE)
        return tr.reset_index(drop=True), te.reset_index(drop=True)
    train_csv, test_csv = _find_dataset_files()
    if not train_csv.is_file() or not test_csv.is_file():
        data_dir_note = ""
        if C.DATA_DIR.exists() and not C.DATA_DIR.is_dir():
            data_dir_note = f"\nNote: {C.DATA_DIR} exists but is not a folder."
        raise FileNotFoundError(
            f"Place UNSW-NB15 CSVs in {C.DATA_DIR} (or run with --demo). "
            f"Expected:\n  {C.TRAIN_CSV.name}\n  {C.TEST_CSV.name}"
            f"\nAlso checked project subfolders under {C.ROOT}.{data_dir_note}"
        )
    train, test = pd.read_csv(train_csv), pd.read_csv(test_csv)
    if len(train) < len(test):  # Some copies have the official split filenames reversed.
        train, test = test, train
    return train, test


def preprocess(demo=False):
    """Returns X_train, X_test, y_train, y_test (DataFrames/arrays) + saves fitted transformers."""
    train, test = load_raw(demo)

    # 1. cleaning: duplicates, missing values
    train = train.drop_duplicates().reset_index(drop=True)
    test = test.drop_duplicates().reset_index(drop=True)

    y_train, y_test = train[C.LABEL_COL].values, test[C.LABEL_COL].values
    cat_tr_labels = train[C.CATEGORY_COL].values if C.CATEGORY_COL in train else None
    drop = [c for c in C.DROP_COLS if c in train.columns]
    X_train, X_test = train.drop(columns=drop), test.drop(columns=drop)

    num_cols = [c for c in X_train.columns if c not in C.CATEGORICAL_COLS]
    cat_cols = [c for c in C.CATEGORICAL_COLS if c in X_train.columns]
    X_train[num_cols] = X_train[num_cols].fillna(X_train[num_cols].median())
    X_test[num_cols] = X_test[num_cols].fillna(X_train[num_cols].median())

    # 2. encode categoricals (unknown categories in test -> -1)
    enc = OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1)
    X_train[cat_cols] = enc.fit_transform(X_train[cat_cols].astype(str))
    X_test[cat_cols] = enc.transform(X_test[cat_cols].astype(str))

    # 3. scaling (fit on train only -> no leakage)
    scaler = StandardScaler()
    X_train_s = pd.DataFrame(scaler.fit_transform(X_train), columns=X_train.columns)
    X_test_s = pd.DataFrame(scaler.transform(X_test), columns=X_test.columns)

    C.MODEL_DIR.mkdir(exist_ok=True)
    joblib.dump({"encoder": enc, "scaler": scaler, "columns": list(X_train.columns),
                 "cat_cols": cat_cols}, C.MODEL_DIR / "preprocessor.joblib")
    return X_train_s, X_test_s, y_train, y_test
