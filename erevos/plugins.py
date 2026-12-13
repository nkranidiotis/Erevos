"""Version 1 of the read-only analysis query interface."""
from dataclasses import dataclass
from pathlib import Path
from contextlib import closing
import json
import sqlite3
import time
from .apk import Package

SCHEMA={
    "sample":"name format arch sha256 partial",
    "functions":"va name instructions suggestion fingerprint partial",
    "instructions":"va function_va mnemonic operands flow target",
    "imports":"va library symbol",
    "strings":"va file_offset value encoding",
    "sections":"file_offset name size executable",
    "findings":"file_offset category kind value evidence hits",
    "intelligence":"va file_offset basis category interpretation caveat",
    "paths":"va category api route effect argument value",
    "bindings":"va caller target role expression origin bits",
    "yara":"file_offset rule identifier size",
    "techniques":"technique label evidence va",
    "comments":"va note",
    "pseudocode":"va line_number code",
    "android":"category item value source",
}
MAX_SQL=16384
MAX_ROWS=1000
MAX_BYTES=2*1024*1024
FUNCTIONS=set("abs avg coalesce count glob ifnull instr length like lower ltrim max min nullif round rtrim substr sum total trim typeof upper".split())


@dataclass(frozen=True)
class Snapshot:
    image:object
    names:dict
    profiles:tuple=()
    comments:tuple=()
    code:tuple=()
    rules:object=None
    techniques:tuple=()
    partial:bool=False

    @property
    def format(self):
        if isinstance(self.image,Package):
            return "DEX" if self.image.name.lower().endswith(".dex") else "APK"
        return self.image.format

    @property
    def partial_input(self):
        if isinstance(self.image,Package):return bool(self.image.warnings)
        return bool(self.partial or self.image.triage["limited"] or self.image.paths_limited or
                    (self.rules and self.rules.limited))

    def tables(self):
        im=self.image
        android=isinstance(im,Package)
        yield "sample",[(im.name,self.format,"Dalvik" if android else im.arch,im.sha256,int(self.partial_input))]
        if android:
            from .intelligence import android
            yield "intelligence",((None,None,"Declaration",key,msg,note) for _,key,msg,note in android(im))
            yield "android",im.rows
            return
        from .intelligence import assess
        report=getattr(im,"assessment",None)
        if not report or getattr(im,"assessed_rules",None) is not self.rules:
            report=assess(im,self.rules,self.techniques)
        yield "intelligence",((ev.address if ev.space=="va" else None,ev.address if ev.space=="file" else None,
                              lead.basis,lead.category,lead.explanation,lead.caveat)
                             for lead in report.leads for ev in lead.evidence[:1])
        yield "functions",((p.va,self.names.get(p.va,p.name),len(p.rows),p.suggestion,p.normalized,int(p.bounded)) for p in self.profiles)
        yield "instructions",((r.va,p.va,r.mnemonic,r.operands,r.flow,r.target) for p in self.profiles for r in p.rows)
        yield "imports",((a.va,a.library,a.symbol) for a in im.imports.values())
        yield "strings",((s.va,s.offset,s.text,s.encoding) for s in im.strings())
        yield "sections",((s.raw_offset,s.name,s.raw_size,int(s.executable)) for s in im.sections)
        yield "findings",((f.offset,f.group,f.kind,f.value,f.context,f.count) for f in im.triage["rows"])
        yield "paths",((f.sites[0],f.category,f.api,f.route(self.names),f.effect,f.argument,f.value) for g in im.paths.values() for f in g)
        yield "bindings",((f.site,root,f.target,f.role,f.expression,f.origin,f.bits) for root,items in getattr(im,"bindings",{}).items() for f in items)
        yield "comments",self.comments
        yield "pseudocode",self.code
        if self.rules:
            yield "yara",((h.offset,h.name,h.identifier,h.size) for h in self.rules.hits)
        yield "techniques",((t.id,t.label,reason,va) for t in self.techniques for reason,va in t.evidence)


def capture(w):
    if isinstance(w.image,Package):return Snapshot(w.image,{})
    source=getattr(w,"source",None)
    rows=w.model.rows
    code=()
    if rows and source:
        code=tuple((rows[idx].va,n,line) for n,(idx,line) in enumerate(zip(source.line_to_row,source.text.splitlines()),1))
    return Snapshot(w.image,w.decoder.names.copy(),w.inventory.entries,tuple(w.annotations.comments.items()),
                    code,w.research.rule_result,w.research.techniques,w.inventory.limited)


def analyze(path):
    """Python API. Analyze an input locally without opening a window."""
    from .workspace import _analyze
    result=_analyze(Path(path))
    if isinstance(result[0],Package):return Snapshot(result[0],{})
    image,decoder,techniques,rules,_,_,index=result
    return Snapshot(image,decoder.names.copy(),index.entries,rules=rules,techniques=techniques,partial=index.limited)


def read_script(path):
    path=Path(path)
    if path.suffix.lower()!=".sql" or not path.is_file():raise ValueError("Choose a .sql file.")
    with path.open("rb") as stream:data=stream.read(MAX_SQL+1)
    if len(data)>MAX_SQL:raise ValueError("Scripts are limited to 16 KiB.")
    return data.decode("utf-8-sig")


def authorize(action,first,second,db,source):
    allowed=(action==sqlite3.SQLITE_SELECT or
             action==sqlite3.SQLITE_READ and first in SCHEMA or
             action==sqlite3.SQLITE_FUNCTION and (second or "").lower() in FUNCTIONS)
    return sqlite3.SQLITE_OK if allowed else sqlite3.SQLITE_DENY


def scalar(value):
    # Keep unsigned addresses lossless when outside SQLite's signed range.
    if isinstance(value,int) and value>0x7fffffffffffffff:return hex(value)
    return value


def query(snapshot,sql,term="",cancel=None):
    if not sql.strip() or len(sql.encode())>MAX_SQL or "\0" in sql:
        raise ValueError("Enter a query of up to 16 KiB.")
    if len(term)>256:raise ValueError("Filter exceeds 256 characters.")
    if "||" in sql:raise ValueError("String concatenation is disabled. Use :term with instr().")
    # Bound work as well as elapsed time, including sorts before the first row.
    ticks=0
    started=time.monotonic()
    def stopped():
        return bool(cancel and cancel.is_set()) or time.monotonic()-started>5
    def progress():
        nonlocal ticks
        ticks+=1
        return ticks>5000 or stopped()
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("PRAGMA temp_store=MEMORY")
        db.execute("PRAGMA trusted_schema=OFF")
        for table,cols in SCHEMA.items():
            db.execute(f"CREATE TABLE {table} ({','.join(cols.split())})")
        db.set_progress_handler(progress,1000)
        try:
            # Compile against the empty schema to identify just the tables read.
            needed=set()
            def inspect(*args):
                if args[0]==sqlite3.SQLITE_READ:needed.add(args[1])
                return authorize(*args)
            db.set_authorizer(inspect)
            params={"term":term}
            db.execute("EXPLAIN "+sql,params).close()
            db.set_authorizer(lambda *_:sqlite3.SQLITE_OK)
            for table,values in snapshot.tables():
                if table in needed:
                    marks=",".join("?" for _ in SCHEMA[table].split())
                    db.executemany(f"INSERT INTO {table} VALUES ({marks})",
                                   (tuple(map(scalar,row)) for row in values))
            db.execute("PRAGMA query_only=ON")
            db.set_authorizer(authorize)
            cur=db.execute(sql,params)
            columns=[d[0] for d in cur.description or ()]
            if not columns or len(columns)>24:raise ValueError("Select between 1 and 24 columns.")
            rows=[]
            size=0
            limited=False
            for row in cur:
                if stopped():raise ValueError("Query cancelled or timed out.")
                if any(isinstance(v,bytes) for v in row):raise ValueError("Select text or numeric columns only.")
                size+=len(json.dumps(row,ensure_ascii=False,allow_nan=False).encode())
                if len(rows)>=MAX_ROWS or size>MAX_BYTES:
                    limited=True
                    break
                rows.append(row)
        except (sqlite3.Error,sqlite3.Warning) as exc:
            if stopped():raise ValueError("Query cancelled or timed out.") from exc
            if ticks>5000:raise ValueError("Query work limit reached. Filter inputs before joining.") from exc
            raise ValueError(f"{exc}. Use one read-only SELECT or nonrecursive WITH query.") from exc
    if stopped():raise ValueError("Query cancelled or timed out.")
    return dict(schema="erevos.query.v1",sample=snapshot.image.name,sha256=snapshot.image.sha256,
                columns=columns,rows=rows,limited=limited,input_partial=snapshot.partial_input,sql=sql,term=term)


def main():
    import argparse
    parser=argparse.ArgumentParser(description="Run an EREVOS SQL plugin on local inputs. Emit one JSON object per input.")
    parser.add_argument("script")
    parser.add_argument("files",nargs="+")
    parser.add_argument("--term",default="")
    args=parser.parse_args()
    try:sql=read_script(args.script)
    except (OSError,ValueError) as exc:parser.error(str(exc))
    failed=False
    for path in args.files:
        try:result=query(analyze(path),sql,args.term)
        except Exception as exc:
            result={"sample":path,"error":str(exc)}
            failed=True
        print(json.dumps(result,allow_nan=False),flush=True)
    return int(failed)


if __name__=="__main__":
    raise SystemExit(main())

