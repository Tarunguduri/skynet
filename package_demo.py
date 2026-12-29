"""Build the presentation archive without analyst data, private reports or raw partitions."""
from pathlib import Path
import zipfile
import pandas as pd

root = Path(__file__).resolve().parent
if __name__ == "__main__":
    files = [root/"data"/f"UNSW_NB15_{part}-set.csv" for part in ("training","testing")]
    parts = [pd.read_csv(f) for f in files]
    heldout = min(parts,key=len)
    sample = heldout.sample(n=300,random_state=42).drop(columns=["label","id","attack_cat"])
    sample.to_csv(root/"data/sample.csv",index=False)
    with zipfile.ZipFile(root/"Skynet-Demo.zip","w",zipfile.ZIP_DEFLATED,compresslevel=3) as out:
        for item in [
            "app.py","cases.py","monitor.py","scoring.py","config.py","data_prep.py",
            "genai_analysis.py","explain.py","templates/index.html","static/ui.js","static/style.css","static/skynet-flow.svg",
            "requirements-live.txt","Start Skynet.cmd","Setup Skynet.cmd","README.md","OPERATIONS.md","DEMO.txt",
            "results/model_comparison.png","results/feature_importance.png",
            "models/Random_Forest.joblib","models/preprocessor.joblib","data/sample.csv",
            "results/model_comparison.csv","network_view.py","inventory-template.csv","test_demo.py","sensor.py",
            "live_features.py","live_models.py","local_ai.py","models/live.joblib","results/live_metrics.json","PRESENTATION.txt"
        ]:
            out.write(root/item,"skynet/"+item)
    print("Packaged", (root/"Skynet-Demo.zip").stat().st_size, "bytes")
