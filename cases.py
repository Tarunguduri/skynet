"""Local analyst queue, stored outside the OneDrive project tree by default."""
import os
import time
import sqlite3
import json
from pathlib import Path
from contextlib import contextmanager

HOME_DIR = Path(os.environ.get("SKYNET_HOME") or Path(os.getenv("LOCALAPPDATA", Path.home())) / "Skynet")
STATES = ("Open", "Investigating", "Confirmed", "False positive", "Resolved")

@contextmanager
def db():
    conn = sqlite3.connect(HOME_DIR / "cases.sqlite3", timeout=8)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()

def init():
    HOME_DIR.mkdir(parents=True, exist_ok=True)
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS cases (
          id INTEGER PRIMARY KEY, created REAL, seen REAL, source TEXT, priority TEXT,
          title TEXT, evidence TEXT, advice TEXT, fingerprint TEXT, hits INTEGER DEFAULT 1,
          status TEXT DEFAULT 'Open', note TEXT DEFAULT '');
        CREATE INDEX IF NOT EXISTS recent ON cases(fingerprint,seen);
        CREATE TABLE IF NOT EXISTS history (
          id INTEGER PRIMARY KEY, case_id INTEGER, at REAL, status TEXT, note TEXT);
        CREATE TABLE IF NOT EXISTS inventory (
          ip TEXT PRIMARY KEY, name TEXT, room TEXT, imported REAL);
        CREATE TABLE IF NOT EXISTS events (
          case_id INTEGER, src TEXT, dst TEXT, at REAL);
        CREATE INDEX IF NOT EXISTS by_time ON events(at);
        CREATE TABLE IF NOT EXISTS predictions(case_id INTEGER PRIMARY KEY, seen REAL, details TEXT);
        CREATE TABLE IF NOT EXISTS summaries(case_id INTEGER PRIMARY KEY, seen REAL, generated REAL, model TEXT, text TEXT);
        """)
        c.execute("DELETE FROM cases WHERE seen < ?", (time.time()-30*86400,))
        c.execute("DELETE FROM history WHERE case_id NOT IN (SELECT id FROM cases)")
        c.execute("DELETE FROM events WHERE at < ? OR case_id NOT IN (SELECT id FROM cases)",(time.time()-86400,))
        for table in ("predictions","summaries"):
            c.execute(f"DELETE FROM {table} WHERE case_id NOT IN (SELECT id FROM cases)")

def attach(ident,details,seen):
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM cases WHERE id=? AND seen=?",(ident,seen)).fetchone():
            previous=c.execute("SELECT details FROM predictions WHERE case_id=? AND seen=?",(ident,seen)).fetchone()
            if previous and json.loads(previous[0])==details:
                return
            c.execute("INSERT OR REPLACE INTO predictions VALUES(?,?,?)",(ident,seen,json.dumps(details)))
            c.execute("DELETE FROM summaries WHERE case_id=?",(ident,))

def record(source, priority, title, evidence, advice, fingerprint="", event=None):
    now = time.time()
    with db() as c:
        c.execute("BEGIN IMMEDIATE")
        prev = None
        if fingerprint:
            prev = c.execute("SELECT id FROM cases WHERE fingerprint=? AND seen>? AND status IN ('Open','Investigating') ORDER BY seen DESC LIMIT 1",
                             (fingerprint,now-300)).fetchone()
        if prev:
            ident=prev[0]
            c.execute("UPDATE cases SET seen=?,hits=hits+1,evidence=? WHERE id=?", (now,evidence,ident))
        else:
            ident=c.execute("""INSERT INTO cases(created,seen,source,priority,title,evidence,advice,fingerprint)
                            VALUES (?,?,?,?,?,?,?,?)""",(now,now,source,priority,title,evidence,advice,fingerprint)).lastrowid
        if event:
            c.execute("INSERT INTO events VALUES(?,?,?,?)",(ident,*event))
        return ident

def review(ident,status,note):
    if status not in STATES or not isinstance(note,str) or len(note)>1200:
        raise ValueError("Choose a valid status and use at most 1,200 characters.")
    with db() as c:
        if not c.execute("UPDATE cases SET status=?,note=? WHERE id=?", (status,note,ident)).rowcount:
            raise ValueError("This case is no longer available.")
        c.execute("INSERT INTO history(case_id,at,status,note) VALUES (?,?,?,?)",
                  (ident,time.time(),status,note))

def detail(ident):
    with db() as c:
        row = c.execute("SELECT * FROM cases WHERE id=?",(ident,)).fetchone()
        if not row:
            raise ValueError("Case unavailable.")
        pred=c.execute("SELECT details FROM predictions WHERE case_id=? AND seen=?",(ident,row['seen'])).fetchone()
        ai=c.execute("SELECT generated,model,text FROM summaries WHERE case_id=? AND seen=?",(ident,row['seen'])).fetchone()
        return dict(row, prediction=json.loads(pred[0]) if pred else None, summary=dict(ai) if ai else None, history=[dict(r) for r in c.execute(
            "SELECT * FROM history WHERE case_id=? ORDER BY id DESC",(ident,))])

def queue(all_rows=False):
    with db() as c:
        rows = c.execute("""SELECT * FROM cases ORDER BY
           status IN ('Open','Investigating') DESC, priority='High' DESC,
           priority='Medium' DESC, seen DESC""" + ("" if all_rows else " LIMIT 500"))
        return [dict(row) for row in rows]

def pending():
    with db() as c:
        return c.execute("SELECT count(*) FROM cases WHERE status IN ('Open','Investigating')").fetchone()[0]
