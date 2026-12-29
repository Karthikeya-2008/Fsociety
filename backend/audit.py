import json
import sqlite3
import os
from contextlib import contextmanager
from datetime import datetime,timedelta,timezone
import re

def redact(text):
    text=re.sub(r"(?i)(api[_ -]?key|password|token|secret)\s*[:=]\s*\S+",r"\1=[REDACTED]",text)
    text=re.sub(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}","[EMAIL]",text)
    return text[:500]

class Audit:
    def __init__(self,path=None):
        self.path=path or os.getenv("AUDIT_DB","audit.db")
        with self.connect() as con:
            con.execute("CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, agent TEXT NOT NULL, data TEXT NOT NULL)")
    @contextmanager
    def connect(self):
        con=sqlite3.connect(self.path, timeout=10)
        try: yield con; con.commit()
        finally: con.close()
    def append(self,event):
        with self.connect() as con:
            cutoff=(datetime.now(timezone.utc)-timedelta(days=30)).isoformat()
            con.execute("DELETE FROM events WHERE timestamp < ?",(cutoff,))
            con.execute("INSERT INTO events VALUES (?,?,?,?)",(event["id"],event["timestamp"],event["agent"],json.dumps(event)))
    def list(self,limit=1000):
        with self.connect() as con:
            cutoff=(datetime.now(timezone.utc)-timedelta(days=30)).isoformat()
            return [json.loads(r[0]) for r in con.execute("SELECT data FROM events WHERE timestamp >= ? ORDER BY timestamp DESC LIMIT ?",(cutoff,limit))]
    def recent_denials(self,agent):
        cutoff=(datetime.now(timezone.utc)-timedelta(minutes=10)).isoformat()
        return sum(1 for e in self.list() if e["agent"]==agent and e["timestamp"]>=cutoff and any(not a["allowed"] for a in e["actions"]))
