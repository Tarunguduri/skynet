"""Skynet local console. Run with python app.py."""
import csv
import io
import threading
import time
import webbrowser
import sys
from datetime import datetime
from flask import Flask,request,jsonify,render_template,Response,abort
from werkzeug.exceptions import HTTPException
from waitress import serve
import cases
import config as C
import monitor
import scoring
import network_view
import sensor
import atexit
import socket
import logging
import live_models
import local_ai
import json

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25*1024*1024
PORT = 8765
HOST = f"127.0.0.1:{PORT}"
BASE = f"http://{HOST}"

@app.before_request
def local_only():
    if request.host!=HOST or request.remote_addr!="127.0.0.1":
        abort(403)
    if request.headers.get("Sec-Fetch-Site")=="cross-site":
        abort(403)
    if request.method=="POST" and (request.headers.get("Origin")!=BASE or
                                    request.headers.get("X-Skynet")!="console"):
        abort(403)

@app.after_request
def protect(response):
    response.headers.update({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                             "Content-Security-Policy":"default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'",
                             "Referrer-Policy":"no-referrer"})
    return response

@app.errorhandler(Exception)
def handle(error):
    if isinstance(error,HTTPException):
        return jsonify(error="Upload limit is 25 MB." if error.code==413 else error.name),error.code
    if isinstance(error,ValueError):
        return jsonify(error=str(error)[:240]),400
    app.logger.exception("Operation failed")
    return jsonify(error="Operation failed. Check the local console, dependencies and model files."),500

@app.get("/")
def home():
    return render_template("index.html")

@app.get("/api/live")
def live():
    return jsonify(monitor.snapshot())

@app.post("/api/sensor/<action>")
def sensor_action(action):
    if not monitor.managed or action not in ("start","stop","check"):
        abort(404)
    {"start":sensor.start,"stop":sensor.stop,"check":sensor.trigger}[action]()
    return jsonify(sensor.status())

@app.get("/api/network")
def network():
    return jsonify(**network_view.local, **network_view.summary(request.args.get("example")=="1"))

@app.post("/api/inventory")
def inventory():
    if request.form.get("clear")=="yes":
        network_view.replace_inventory(None)
    elif "file" in request.files:
        network_view.replace_inventory(request.files["file"].read(2_000_001))
    else:
        raise ValueError("Choose an inventory file.")
    return jsonify(saved=True)

@app.get("/api/cases")
def listing():
    return jsonify(cases.queue())

@app.post("/api/flows/<token>")
def review_flow(token):
    return jsonify(id=live_models.review(token))

@app.post("/api/cases/<int:ident>/summary")
def summarize(ident):
    return jsonify(local_ai.generate(ident))

@app.get("/api/flow_metrics")
def flow_metrics():
    return jsonify(json.loads((C.RESULT_DIR/"live_metrics.json").read_text()))

@app.get("/api/cases/<int:ident>")
def case(ident):
    return jsonify(cases.detail(ident))

@app.post("/api/cases/<int:ident>")
def review(ident):
    data = request.get_json()
    cases.review(ident,data.get("status"),data.get("note",""))
    return jsonify(cases.detail(ident))

@app.post("/api/flag")
def flag():
    key = request.get_json()
    for peer in monitor.snapshot()["connections"]:
        if peer==key:
            evidence = (f"{peer['app']} (PID {peer['pid']}) • Local {peer['local']} port {peer['port']} "
                        f"↔ Peer {peer['remote']} port {peer['remote_port']}. TCP established at observation.")
            return jsonify(id=cases.record("Analyst","Low","Review connection · "+peer["app"],evidence,
                            "Confirm the process owner and expected service. This connection was selected manually.",
                            "manual:"+evidence))
    raise ValueError("That connection has closed. Refresh the live view.")

@app.post("/api/score")
def score():
    f = request.files.get("file")
    if f is None and request.form.get("sample")!="yes":
        raise ValueError("Choose a CSV or use Analyze sample.")
    return jsonify(scoring.score(f.read() if f is not None else None))

@app.post("/api/explain")
def explain():
    data = request.get_json()
    return jsonify(id=scoring.open_case(data.get("token"),data.get("row")))

@app.get("/api/benchmarks")
def benchmark():
    with (C.RESULT_DIR/"model_comparison.csv").open(encoding="utf-8-sig") as f:
        return jsonify(list(csv.DictReader(f)))

@app.get("/cases.csv")
def export():
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    columns = ["id","created","seen","priority","source","title","hits","status","evidence","advice","note"]
    writer.writerow(columns+["model_evidence","summary_model","generated_summary"])
    def safe(s):
        return "'"+s if isinstance(s,str) and s.lstrip().startswith(("=","+","-","@")) else s
    for row in cases.queue(all_rows=True):
        for k in ["created","seen"]:
            row[k] = datetime.fromtimestamp(row[k]).astimezone().isoformat(timespec="seconds")
        full=cases.detail(row["id"])
        ai=full["summary"] or {}
        writer.writerow([safe(row[k]) for k in columns]+[json.dumps(full['prediction']) if full['prediction'] else "",
                         ai.get("model",""),safe(ai.get("text",""))])
    return Response("\ufeff"+buffer.getvalue(),content_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition":"attachment; filename=skynet-cases.csv"})

def expire():
    while True:
        time.sleep(60)
        with scoring.guard:
            if scoring.cache and time.monotonic()-scoring.cache["at"]>1800:
                scoring.cache.clear()

if __name__=="__main__":
    with socket.socket() as probe:
        try:
            probe.bind(("127.0.0.1",PORT))
        except OSError:
            print("Port 8765 is already in use. If Skynet is running, use the existing dashboard.")
            if "--open" in sys.argv:
                webbrowser.open(BASE)
            sys.exit(0)
    cases.init()
    if not monitor.EVE and sensor.CONFIG.exists() and sensor.EXE.exists():
        monitor.managed=True
        monitor.EVE=str(sensor.EVE)
        atexit.register(sensor.stop)
        if sensor.EVE.exists() and sensor.EVE.stat().st_size>20*1024*1024:
            sensor.EVE.replace(sensor.LOG/"eve.previous.json")
        sensor.EVE.touch(exist_ok=True)
        try:
            sensor.start()
        except (OSError,ValueError):
            logging.exception("Local sensor could not start")
        threading.Thread(target=sensor.recover,daemon=True).start()
    threading.Thread(target=network_view.run,daemon=True).start()
    threading.Thread(target=live_models.run,daemon=True).start()
    threading.Thread(target=monitor.run,daemon=True).start()
    threading.Thread(target=expire,daemon=True).start()
    print(f"Skynet   {BASE}   |   Ctrl+C to stop",flush=True)
    if "--open" in sys.argv:
        threading.Timer(1.2,webbrowser.open,args=(BASE,)).start()
    serve(app,host="127.0.0.1",port=PORT,threads=6,max_request_body_size=26*1024*1024)
