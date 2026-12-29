<a id="top"></a>

![Skynet. Suricata sends signature alerts and six model scores to an analyst for case review.](static/skynet-flow.svg)

<p align="center">
  <a href="#run-locally"><img alt="Run locally" src="https://img.shields.io/badge/Run_locally-08796D?style=for-the-badge" /></a>
  <a href="#demonstrate-the-system"><img alt="Demo steps" src="https://img.shields.io/badge/Demo_steps-2563A4?style=for-the-badge" /></a>
  <a href="#how-it-works"><img alt="Architecture" src="https://img.shields.io/badge/Architecture-4C4399?style=for-the-badge" /></a>
  <a href="#results-and-tradeoffs"><img alt="Results" src="https://img.shields.io/badge/Results-A44715?style=for-the-badge" /></a>
  <a href="OPERATIONS.md"><img alt="Sensor setup" src="https://img.shields.io/badge/Sensor_setup-14384C?style=for-the-badge" /></a>
</p>

# Skynet

**Cyber Attack Prediction and Intelligent Threat Analysis using Traditional Machine Learning, Deep Learning and Generative AI**

Skynet is a Windows research prototype for reviewing network activity. It brings Suricata signature alerts, six model scores, possible attack families and local AI review suggestions into one case history. It runs on one analyst's workstation.

[Demo walkthrough](DEMO.txt) · [Presentation script](PRESENTATION.txt) · [Glossary](#technologies-and-terminology) · [Data handling](#scope-and-data-handling)

> [!IMPORTANT]
> A high score means a record deserves review. Skynet leaves traffic running and keeps signature matches visible even when model scores are low.

## Why we built it

A college lab administrator may need to answer three questions quickly. Which workstation appears in repeated alerts? What evidence made a connection look unusual? What should someone verify before taking action?

We built Skynet to study how four traditional classifiers and two neural networks handle network records, then extended the experiment to real traffic. A signature match, a model score and a language model suggestion have different meanings. The case panel keeps the original observations visible so an analyst can check each claim. Skynet classifies observed activity and leaves response decisions to a person.

## How it works

Suricata sends signature alerts directly to the case history. Skynet scores flow records separately. CSV analysis uses a different set of features from the live monitor.

<details open>
<summary><strong>View the architecture diagram</strong></summary>

```mermaid
flowchart TD
    A[Local adapter and Npcap] --> B[Suricata]
    B --> C[Signature alerts]
    B --> D[Flow records and alert snapshots]
    D --> E[10 features and six models]
    E --> F[Mean attack score]
    G[UNSW-NB15 CSV] --> H[42 features and Random Forest]
    H --> I[SHAP explanation]
    F --> J[Family classifier for flows]
    H --> K[Family classifier for CSV]
    C --> L[Case evidence and analyst review]
    J --> L
    K --> L
    I --> L
    L --> M[Local Qwen3 review suggestion]
    M --> N[Review history and CSV export]
```

</details>

<details>
<summary><strong>Explore the six implementation steps</strong></summary>

1. **Prepare the data.** We used the two [UNSW-NB15 partitions](https://doi.org/10.26190/5d7ac5b1e8485), with 175,341 training records and 82,332 test records. The loader accounts for reversed filenames in the project copy. We removed the identifier and target columns, encoded categories and fitted scaling on the training partition.
2. **Compare six classifiers.** We trained Logistic Regression, Decision Tree, Random Forest, a calibrated linear Support Vector Machine, a multilayer perceptron and a one-dimensional convolutional neural network. The CSV console uses the original Random Forest and shows its top five SHAP contributions.
3. **Adapt to live traffic.** Suricata supplies different measurements from the original dataset. We trained a second version of each algorithm on duration, packet and byte counts in both directions, two mean packet sizes and three protocol indicators. Socket data from Windows is displayed separately. A flow can arrive after a connection closes or times out. A signature alert can provide an earlier snapshot.
4. **Rank possible families.** Separate Random Forest classifiers trained on attack records rank Analysis, Backdoor, DoS, Exploits, Fuzzers, Generic, Reconnaissance, Shellcode and Worms. A family score is conditional on the record being an attack. Ordinary flows below the threshold are marked unflagged.
5. **Explain and review.** The live panel shows six scores and the largest Random Forest tree-path contributions. Skynet writes the factual summary from stored evidence. Qwen3 generates a suggested verification step on demand. Analysts can save a status, notes and a case export.
6. **Associate devices.** An optional [inventory CSV](inventory-template.csv) maps alert IPs to device names and rooms. Check the device assignment at the event time. A source IP alone cannot establish responsibility.

</details>

[Back to top ↑](#top)

## Results and tradeoffs

![Comparison of the six original models on UNSW-NB15](results/model_comparison.png)

| Experiment | Records evaluated | F1 | Recall | False positive rate |
|---|---:|---:|---:|---:|
| Original 42-feature Random Forest | 82,332 | 0.8940 | 98.51% | 26.79% |
| Six-model flow ensemble at a 95% review threshold | 72,513 | 0.6952 | 53.33% | 0.075% |

The second row covers TCP, UDP and ICMP records only. The threshold was chosen during exploratory evaluation to reduce false alarms, and it misses nearly half the attacks in that subset. These figures are development benchmarks. Neither row estimates accuracy on a real campus network. Suricata alerts are retained independently of this threshold.

Family classification on known attack records gave macro F1 of 0.498 for flow features and 0.479 for CSV features. Rare categories can be difficult to distinguish. The complete flow pipeline including the normal class scored 0.248 macro F1 on the eligible subset. Use family rankings as investigation leads.

See the [six original results](results/model_comparison.csv) and [per-family and pipeline metrics](results/live_metrics.json).

[Back to top ↑](#top)

## Run locally

### Already have a configured demo folder?

Connect to Wi-Fi and double-click **Start Skynet.cmd**. Visit [the local console](http://127.0.0.1:8765/). Keep the launcher open. A separately built demo ZIP includes trained artifacts. Python, Ollama, Suricata and Npcap are installed separately.

### Starting from the GitHub source

Use Windows with 64-bit Python 3.12. Run these PowerShell commands in the repository root. The repository excludes raw records, trained files, API keys, private reports and live logs.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
New-Item -ItemType Directory -Force -Path data
```

Obtain the partitioned CSVs from the [UNSW-NB15 dataset record](https://doi.org/10.26190/5d7ac5b1e8485). Save them as `data/UNSW_NB15_training-set.csv` and `data/UNSW_NB15_testing-set.csv`. Use the labeled partitions with the 42 input fields. The four raw data shards use a different schema.

```powershell
.\.venv\Scripts\python.exe train_models.py
.\.venv\Scripts\python.exe train_live.py
.\.venv\Scripts\python.exe package_demo.py
.\.venv\Scripts\python.exe app.py --open
```

The first command produces the full-feature models and fitted preprocessor. The second builds the live models, family classifiers and evaluation results. Packaging creates the 300-row held-out sample and a local demo archive. Retraining can change benchmark results. Run `explain.py` with the same training inputs to regenerate the research plots. Use a separate working copy for synthetic experiments.

### Enable local GenAI and live capture

- Install [Ollama](https://ollama.com/download/windows) and run `ollama pull qwen3:1.7b`. Skynet uses the [local chat API](https://docs.ollama.com/api/chat). No cloud key is needed for the main console. The separate Streamlit research dashboard has an optional cloud integration.
- For a managed Windows sensor, install [Npcap](https://npcap.com/) and follow [the local sensor setup](OPERATIONS.md#local-suricata-on-windows). Alternatively, point `SKYNET_EVE` at an existing authorized [Suricata EVE](https://docs.suricata.io/en/suricata-8.0.9/output/eve/eve-json-format.html) file before starting the app. Enable flow events and alert flow metadata. The reader follows new events from startup.
- Without a sensor, the host monitor and trained CSV workflow are available. The one-click live check requires the managed local sensor and its marker rule.

## Demonstrate the system

| Step | Dashboard action | Evidence to show |
|---|---|---|
| 1 | **Model results** | Compare the six benchmark models and explain the false-alarm tradeoff. |
| 2 | **Live monitor → Run live check → View alert** | A harmless UDP marker triggers signature 9900101. Show the timestamp and six scores. The check resolves automatically. |
| 3 | **Live ML & deep learning → Review & save** | Inspect a completed flow, the individual model scores and tree-path contributions. |
| 4 | **CSV analysis → Analyze sample → Explain & save** | Select a flagged record. Show its tentative family and SHAP values. |
| 5 | **Generate summary** | Distinguish the recorded facts from the local model's suggested check. |
| 6 | **Cases → Save review** | Reopen the case to show the saved status, notes and history. |
| 7 | **Network → Lab example** | Optional simulated device investigation. Use the Sensor data tab for actual sensor events. |

<details>
<summary><strong>Why did Suricata raise an alert when the models gave a low score?</strong></summary>

The live check sends a harmless marker that matches a specific rule. The six models only see flow measurements. Skynet records the marker as a resolved sensor check and excludes it from incident decisions.

</details>

<details>
<summary><strong>What can I show if the sensor is unavailable?</strong></summary>

Open **Cases**, filter by **Resolved** and choose a saved **Sensor check** if one exists. Identify it as a previous check. In **CSV analysis**, choose **Analyze sample** to demonstrate the trained classifier and its explanation.

</details>

[Back to top ↑](#top)

## Technologies and terminology

| Term or tool | Role in this project |
|---|---|
| IDS, Npcap and Suricata | An intrusion detection system inspects traffic visible to the capture adapter and reports rule matches. |
| EVE JSON | Suricata's event stream. A flow summarizes a conversation, while an alert records a rule match. |
| ML and DL | Machine learning and deep learning. The MLP uses dense layers and the 1D-CNN applies filters across the ordered input features. |
| scikit-learn, TensorFlow and Keras | Fit classifiers and neural networks. NumPy runs the exported neural weights during live inference. |
| pandas, NumPy and joblib | Prepare tabular records, transform features and load trusted model artifacts. |
| XAI and SHAP | Explainable AI. SHAP estimates how each feature shifts a CSV prediction. Live forest contributions use a separate tree-path method. |
| GenAI, Ollama and Qwen3 | Generative AI suggests what to verify from the supplied case evidence. An analyst reviews the draft. |
| Flask, Waitress and SQLite | Serve the local application and store case decisions, predictions, summaries and inventory. |
| psutil, JavaScript and Canvas | Read host counters and TCP sockets, update the tables and draw the traffic chart. |
| Precision and recall | Precision is the share of flagged records that are attacks. Recall is the share of attacks detected. |
| F1 and macro F1 | F1 balances precision and recall. Macro F1 averages class scores with equal weight. |
| FPR and ROC AUC | FPR is the share of normal traffic flagged. ROC AUC describes ranking performance across thresholds. |

## Scope and data handling

Skynet is a single-analyst pilot bound to IPv4 loopback. It does not block traffic. Live coverage depends on sensor placement. The Windows neighbor cache provides partial visibility only. The console has no multi-user authentication. Use a trusted computer and authorized traffic. IP masking is for display only. Case exports contain unmasked evidence and notes.

The [operations guide](OPERATIONS.md) covers retention, sensor setup, external feeds and model files. Run `python test_demo.py` after preparing the models and sample. The checks use a temporary case database. A live marker confirms the integration works on the selected adapter, but cannot establish detection accuracy.

[Back to top ↑](#top)
