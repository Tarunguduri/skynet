"""Central configuration for the project."""
from pathlib import Path

ROOT = Path(__file__).parent
DATA_DIR = ROOT / "data"
MODEL_DIR = ROOT / "models"
RESULT_DIR = ROOT / "results"

# UNSW-NB15 official partitioned files (download from the UNSW site / Kaggle)
TRAIN_CSV = DATA_DIR / "UNSW_NB15_training-set.csv"
TEST_CSV = DATA_DIR / "UNSW_NB15_testing-set.csv"

LABEL_COL = "label"          # 0 = normal, 1 = attack
CATEGORY_COL = "attack_cat"  # attack family name
DROP_COLS = ["id", "attack_cat", "label"]
CATEGORICAL_COLS = ["proto", "service", "state"]

RANDOM_STATE = 42
