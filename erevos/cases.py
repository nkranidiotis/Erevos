"""Local case notebook. Snapshot summaries only, keyed by file digest."""
import json
from pathlib import Path
import sqlite3
from contextlib import closing


class Cases:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with closing(self.connect()) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS notes(
                investigation TEXT NOT NULL COLLATE NOCASE, digest TEXT NOT NULL,
                address TEXT NOT NULL, filename TEXT NOT NULL, note TEXT NOT NULL,
                snapshot TEXT NOT NULL, updated TEXT DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(investigation,digest,address))""")

    def connect(self):
        return sqlite3.connect(self.path,timeout=2)

    def save(self, case, image, summary, note=None):
        if not case.strip() or len(case)>120 or len(note or "")>16000:
            raise ValueError("Enter a case name up to 120 characters and notes up to 16000.")
        data={k:v for k,v in summary.items() if k not in ("edges","code")}
        data["effects"]=data.get("effects",[])[:32]
        data["returns"]=data.get("returns",[])[:32]
        with closing(self.connect()) as db, db:
            key=(case.strip(),image.sha256,hex(summary.get("address",0)))
            if note is None:
                saved=db.execute("SELECT note FROM notes WHERE investigation=? AND digest=? AND address=?",key).fetchone()
                note=saved[0] if saved else ""
            db.execute("INSERT OR REPLACE INTO notes(investigation,digest,address,filename,note,snapshot) VALUES (?,?,?,?,?,?)",
                       (case.strip(),image.sha256,hex(summary.get("address",0)),image.name,note,json.dumps(data,ensure_ascii=False)))

    def exists(self, case, digest, address):
        with closing(self.connect()) as db:
            return db.execute("SELECT 1 FROM notes WHERE investigation=? AND digest=? AND address=?",
                              (case,digest,hex(address))).fetchone() is not None

    def search(self, query="", limit=250):
        with closing(self.connect()) as db:
            records=db.execute("""SELECT investigation,digest,address,filename,note,snapshot,updated FROM notes
              WHERE instr(lower(investigation||' '||digest||' '||filename||' '||address||' '||note||' '||snapshot),lower(?))
              ORDER BY updated DESC,rowid DESC LIMIT ?""",(query,min(1000,max(1,limit))))
            return [dict(case=c,digest=d,address=int(a,16),file=f,note=n,summary=json.loads(s),updated=t)
                    for c,d,a,f,n,s,t in records]
