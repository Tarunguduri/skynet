# Skynet operations guide

Skynet is a local network monitoring and case review console for one analyst.
For the college presentation, follow [DEMO.txt](DEMO.txt).

## Start on a configured Windows laptop

Double-click **Start Skynet.cmd** and leave the console open. The local address is
http://127.0.0.1:8765/ . If already running, open that address directly.
Stop a manually launched instance with Ctrl+C in its console. Closing the browser
leaves the collector running. Start the program again after restarting Windows.
The console uses no external web assets or cloud API keys.

## Install on another Windows machine

Extract Skynet-Demo.zip locally. Use 64-bit Python 3.12 with the Windows Python
launcher. Double-click **Setup Skynet.cmd** once with internet access for packages,
then **Start Skynet.cmd**. The zip contains application files, a model, a preprocessor,
benchmark results and a sample. It does not bundle Python or installed packages.
Only use trusted model files. Joblib deserialization can execute Python code.

Equivalent PowerShell commands in the extracted directory

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-live.txt
.\.venv\Scripts\python.exe app.py --open
```

## What the live monitor sees

The collector samples system-wide network byte counters and non-loopback TCP
connections and listeners approximately every three seconds. Rates include
virtual adapters and may count VPN traffic more than once. Short sessions may
be missed. No packet contents are collected. The graph holds up to 300 samples.
Pause view freezes the display while collection continues.

- The upload rule needs 22 samples. It flags two consecutive uploads above
  both 2 MB/s and eight times the preceding median over up to 40 samples.
- The public peer rule flags a process with at least 40 distinct simultaneous
  public TCP peers for two samples. Either endpoint may have initiated a session.
- These thresholds are pilot defaults. Browsers and backups can trigger them.
  Findings support review. They do not identify malware or forecast future attacks.

## Network and device investigation

Network reads Windows IPv4 profiles, gateways and the local neighbor cache
about every 30 seconds. The network name is a Windows profile label.
The cache only shows some recently seen addresses and can contain stale entries.
It does not indicate the complete set of associated wireless clients.

For a school deployment, ask IT for a current wireless controller client export
or a lab asset list with addresses. Use inventory-template.csv as a format guide.
In Network, open the import panel and choose Replace inventory. This replaces
the snapshot in local SQLite. Clear inventory removes the snapshot.
Device names and rooms are visible even with IP masking on, so use lab IDs.

New Suricata alerts are grouped by address over 24 hours. Rows list inventory
matches first, then unmatched addresses. Inspect shows up to ten recent events
for the address. Both source and destination are recorded. No alert is proof
that a device is infected. Compare the IP assignment at event time with DHCP
and controller records. Shared addresses, reassigned IPs and overlapping
networks can cause misleading matches. Use one address space per inventory.
The example is simulated and never saved as a case. Sensor records from before
this upgrade do not appear in the new device counts.

Run `python test_demo.py` to check the app offline with temporary case data.

## Local Suricata on Windows

### First installation from source

Use a 64-bit Windows host with the Npcap driver and permission to monitor
the selected adapter. These commands reproduce the layout for the managed
sensor using the [Suricata 8.0.9 Windows installer](https://suricata.io/download/)
and an [ET Open rules snapshot](https://rules.emergingthreats.net/open/suricata-8.0.0/).
Run from the repository root after setting up Python. Stop the console first.
The MSI administrative image is extracted under the current Windows account.

```powershell
$sensorRoot = Join-Path $env:LOCALAPPDATA 'Skynet'
New-Item -ItemType Directory -Force -Path $sensorRoot
$installer = Join-Path $sensorRoot 'Suricata-8.0.9.msi'
Invoke-WebRequest 'https://www.openinfosecfoundation.org/download/windows/Suricata-8.0.9-1-64bit.msi' -OutFile $installer
if ((Get-AuthenticodeSignature $installer).Status -ne 'Valid') { throw 'Invalid installer signature' }
$arguments = '/a "{0}" /qn /norestart TARGETDIR="{1}\oisf"' -f $installer,$sensorRoot
Start-Process msiexec.exe -ArgumentList $arguments -Wait
Invoke-WebRequest 'https://rules.emergingthreats.net/open/suricata-8.0.0/emerging.rules.tar.gz' -OutFile "$sensorRoot\et-open.tar.gz"
.\.venv\Scripts\python.exe sensor.py
Get-Content "$sensorRoot\sensor\validation.log" -Tail 5
```

Confirm validation succeeded before starting the app. Rule counts change as
ET Open is updated. For a different interface set `$env:SKYNET_ADAPTER`
to the authorized adapter name before launching in the same PowerShell session.

### Running the sensor

Start Skynet.cmd starts the local sensor with the console on this PC. Open
Live monitor and wait for Capturing. Statistics arrive every five seconds.
Skynet retries capture when the selected adapter returns or changes address.
If needed, use Stop sensor and Start sensor to rebind manually. A manual
stop disables recovery. Pause view only pauses screen updates.

Run live check sends one harmless UDP datagram to the documentation address
192.0.2.123 on port 55001 with TTL 1. The demonstration rule (SID 9900101)
matches the specific marker. Skynet reads the EVE event and automatically
resolves its case, separate from incident counts. No network response is
required. If there is no alert, check the Wi-Fi route and any VPN first.

The managed installation expects Suricata 8.0.9 in %LOCALAPPDATA%\Skynet\oisf\PFiles\Suricata.
The sensor uses the existing Npcap driver, single-thread capture and passive
IDS mode. Windows NIC offload may affect packet visibility. Selected ET Open
signature groups, supporting rules and bundled protocol alerts are a snapshot,
with no automatic updates. No packet capture files are saved. The sensor writes
local alert metadata and statistics to %LOCALAPPDATA%\Skynet\sensor\eve.json.
Above 20 MB it is rotated at next launch, keeping one previous file. Review
engine.log and validation.log in that folder for startup problems.

The ZIP contains integration code only. The installation, driver, signature
snapshot and local logs stay on this laptop. For another PC use an external
feed as below or configure an equivalent local installation. Run python
sensor.py only when rebuilding the existing local configuration with the sensor
stopped. It expects the official MSI administrative image under oisf and
et-open.tar.gz in %LOCALAPPDATA%\Skynet. The SKYNET_ADAPTER environment
variable overrides the default WiFi adapter name.

## Optional external network alerts

Setting SKYNET_EVE selects an external source instead of starting the local sensor.
If your organization already has a Suricata sensor, point the console at a readable
local copy of its continuously updated EVE JSON lines file. Stop any running instance
first. In PowerShell set the actual path before launching in the same window.

```powershell
$env:SKYNET_EVE = 'D:\SecurityLogs\eve.json'
& '.\Start Skynet.cmd'
```

The reader starts at the end of the existing file and processes newly appended
alert events. The sensor determines network coverage. Existing alerts and
alerts written during downtime are skipped. A missing file shows Unavailable.
This is a local pilot feed with no durable ingestion checkpoint or loss guarantee.
See [Suricata EVE fields](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html).

## Case data and access

Skynet binds to IPv4 loopback. Use a trusted single-user Windows account.
Local programs and other users on this PC may reach the service. There is no
account system, customer isolation or remote deployment configuration.
Keep it on loopback. Network-wide visibility comes from a sensor feed.

Cases and review notes are stored in %LOCALAPPDATA%\Skynet\cases.sqlite3
unless SKYNET_HOME is set. Repeated matching alerts within five minutes update
the count and latest evidence while preserving the analyst's decision. Startup
removes cases last seen over 30 days ago. The IP mask is for presentation only.
Notes are free text. CSV export contains full addresses, evidence and latest notes.
Do not project or distribute raw case files. No case records enter the demo zip.

## Live model analysis

Suricata emits EVE flow metadata on flow closure or timeout and can supply
an earlier snapshot with an alert. The background worker scores these records
independently of signature detection. Long sessions may take minutes to close.
Only TCP, UDP and ICMP records with timestamps and bidirectional packet and
byte counters are supported. The local configuration enables these records
without storing packet payloads. External feeds must include EVE flow events.
The console keeps 250 recent observations in memory and exposes the newest
eight in the table. Use Review & save to keep a flow as a case. Incomplete
or unsupported records and dropped batches are counted separately.

The original 42-column dataset includes fields unavailable in EVE. Live
variants of the same six algorithms were retrained on seven log-transformed
numeric values (duration, directional packet counts, bytes and mean sizes)
and three protocol indicators. The training partition supplies normalization.
The two neural networks run with their exported weights via NumPy. Forest
contributions show average score changes along tree paths. These are distinct
from SHAP in the CSV workflow. Byte accounting and session boundaries may
differ between EVE and UNSW-NB15.

The mean of the six scores is a review heuristic. The 95% threshold was
chosen after exploratory evaluation to reduce false alarms. On 72,513
eligible benchmark records it yielded 53.33% recall and 0.075% false positives.
These are development results and do not establish campus accuracy. Individual
models use a 50% cut in the full benchmark table. Signature alerts remain
independent. Checks are excluded from incident decisions. Attack-only forests
rank nine families separately for CSV and flow data. Conditional rankings
for unflagged flows only apply if other evidence establishes an attack.
See results/live_metrics.json for class metrics and the complete pipeline.
Run python train_live.py in the full training environment to rebuild. Restart
Skynet after replacing artifacts. The demo ZIP contains live.joblib, including
exported network weights, and excludes the training environment.

## GenAI

Open a saved case and choose Generate summary. Skynet uses the local Ollama
service on 127.0.0.1 port 11434 and qwen3:1.7b. If Ollama is installed but
stopped, Skynet attempts to start the local server. On another laptop install
Ollama and pull qwen3:1.7b first. The model is separate from the ZIP. The
app states recorded facts and Qwen writes a review suggestion. Verify drafts
against the evidence. Drafts persist with the case and are included in CSV
exports. If inference fails, the UI reports the error and keeps the evidence.

## Offline models

Use Analyze sample or upload a UTF-8 CSV following data/sample.csv. The 42
required model features must be present with no empty fields. Extra columns
including labels are ignored. The app shows the highest 100 scores. A record
above 0.5 is flagged. Explain & save uses SHAP and a deterministic summary.
The latest transformed batch stays in memory for about 30 minutes or until
replaced. Uploaded batches are not saved as project files.

The repository includes research scripts, charts and aggregate metrics.
Generate trained artifacts and the sample locally following README.md.
The smaller UNSW-NB15 partition is held out regardless of its filename.
Do not apply this size convention to unrelated datasets.

For research, install requirements.txt in a separate environment and use
streamlit run research_dashboard.py. That interface can use an optional
Anthropic API key. The local Skynet console always uses offline summaries.
Training and explain.py can overwrite model files. Work on a separate copy
for experiments. Run python package_demo.py from the full workspace to rebuild
the sample and demo zip. The presentation archive excludes the research scripts
that are unnecessary at runtime, the personal documents and the raw partitions.
