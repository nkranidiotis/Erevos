"""Versioned workspace snapshots. Only local references, never PE contents."""
import json
import re
from pathlib import Path
from dataclasses import asdict
from .research import RuleHit, RuleResult
from .session import AnnotationStore, atomic_write
from .trace import Trace
from .fileio import read_bounded

LIMIT = 32 * 1024 * 1024
MAX_TABS = 12
SCHEMA = "erevos.workspace.v1"


def check(ok):
    if not ok:
        raise ValueError("Invalid EREVOS project data.")


def local(path):
    check(isinstance(path,str) and Path(path).is_absolute() and "\0" not in path
          and not path.replace("/", "\\").startswith("\\\\") and ":" not in path[2:])


def validate_link(doc):
    check(isinstance(doc,dict))
    local(doc["path"])
    check(re.fullmatch("[0-9a-f]{64}",doc["sha256"]))


def location(pair):
    check(isinstance(pair,list) and len(pair)==2 and pair[0] in ("va","file")
          and type(pair[1]) is int and 0<=pair[1]<2**64)


def saved_rules(data):
    check(isinstance(data,dict) and type(data["limited"]) is bool)
    check(type(data["matches"]) is int and 0<=data["matches"]<2**32)
    check(isinstance(data["sources"],(tuple,list)) and all(isinstance(v,str) for v in data["sources"]))
    hits=[]
    check(isinstance(data["hits"],(tuple,list)) and len(data["hits"])<=1000)
    for entry in data["hits"]:
        hit=RuleHit(**entry)
        check(all(isinstance(x,str) for x in (hit.name,hit.identifier,hit.source)))
        check(all(x is None or (type(x) is int and 0<=x<2**64) for x in (hit.offset,hit.size)))
        hits.append(hit)
    return RuleResult(data["matches"],tuple(hits),tuple(data["sources"]),data["limited"])


def validate(data):
    check(isinstance(data,dict) and data["schema"]==SCHEMA)
    docs=data["tabs"]
    check(isinstance(docs,list) and len(docs)<=MAX_TABS)
    check(type(data["active"]) is int and 0<=data["active"]<max(1,len(docs)))
    check(re.fullmatch("[a-f0-9]{0,1024}",data["geometry"]))
    for d in docs:
        validate_link(d)
        if d.get("format")=="apk":
            check(Path(d["path"]).suffix.lower() in (".apk",".dex"))
            check(isinstance(d["mode"],str) and isinstance(d["query"],str) and len(d["query"])<=32767)
            continue
        if d.get("member"):
            check(Path(d["path"]).suffix.lower()==".apk" and re.fullmatch(r"lib/[^/]+/[^/]+\.so",d["member"]))
            check(re.fullmatch("[0-9a-f]{64}",d["container_sha"]))
        else:
            check(Path(d["path"]).suffix.lower() not in (".apk",".dex"))
        AnnotationStore(d["sha256"]).restore(d["notes"])
        if d.get("comparison"):
            validate_link(d["comparison"])
        if d.get("rules"):
            saved_rules(d["rules"])
        if d.get("trace"):
            Trace.parse(json.dumps(d["trace"]),d["sha256"])
        check(d.get("triage_mode","Static triage") in ("Static triage","Review","Network","Local","Hashes","Capabilities","Call paths","Decoded","Intelligence"))
        check(isinstance(d.get("triage_filter",""),str) and len(d.get("triage_filter",""))<=32767)
        check(isinstance(d["filter"],str) and len(d["filter"])<=32767)
        check(isinstance(d["history"],list) and len(d["history"])<=256)
        for item in d["history"]:
            location(item)
        if d["cursor"] is not None:
            location(d["cursor"])
        check(type(d["position"]) is int and -1<=d["position"]<len(d["history"]))
        check(type(d["event"]) is int and -1<=d["event"]<20000)
        check(isinstance(d["views"],list) and len(d["views"])==3 and
              all(type(i) is int and -1<=i<100 for i in d["views"]))
        check(isinstance(d["layout"],dict))
        for key,(sizes,geo) in d["layout"].items():
            check(key in ("Symbols","Inspector","Research") and isinstance(sizes,list)
                  and len(sizes)==2 and all(type(n) is int and 0<=n<=16777215 for n in sizes))
            check(re.fullmatch("[a-f0-9]{0,1024}",geo))
    return data


def read(path):
    raw=read_bounded(path,LIMIT,"Project exceeds 32 MiB.")
    try:
        return validate(json.loads(raw))
    except (KeyError,TypeError,RecursionError,OverflowError) as exc:
        raise ValueError("Malformed EREVOS project.") from exc


def geometry(widget):
    return bytes(widget.saveGeometry().toHex()).decode()


def snapshot(w):
    if w.pending:
        return w.pending
    if w.package_view:
        view=w.package_view
        return dict(format="apk",path=w.file_path,sha256=w.image.sha256,
                    mode=view.mode.currentText(),query=view.query.text())
    cursor=None
    if w.current:
        cursor=["va",w.current.va]
    elif w.address_status.text().startswith("File "):
        cursor=["file",int(w.address_status.text()[5:],16)]
    layout={}
    for key,(splitter,_,_) in w.tools.panels.items():
        dialog=w.tools.floats.get(key)
        sizes=w.original_sizes[splitter] if w.maximized_pane else w.tools.layout.get(key,splitter.sizes())
        layout[key]=[sizes,geometry(dialog) if dialog else ""]
    doc=dict(path=w.file_path,sha256=w.image.sha256,notes=json.loads(w.annotations.head),
             cursor=cursor,history=list(map(list,w.history)),position=w.history_position,
             views=[t.currentIndex() for t in (w.code_tabs,w.inspect,w.research.tabs)],
             triage_mode=w.research.mode.currentText(),triage_filter=w.research.query.text(),
             filter=w.symbol_filter.text(),layout=layout,event=w.trace_position)
    if getattr(w,"member",None):
        doc.update(member=w.member,container_sha=w.image.container_sha)
    if getattr(w,"custom_rules",False) and w.research.rule_result:
        doc["rules"]=asdict(w.research.rule_result)
    if w.research.trace:
        doc["trace"]=dict(schema="erevos.trace.v1",sample_sha256=w.image.sha256,
                          events=[dict(vars(e),registers=dict(e.registers)) for e in w.research.trace.events])
    candidate=w.research.candidate_image
    if candidate and w.compare_path:
        doc["comparison"]=dict(path=w.compare_path,sha256=candidate.sha256)
    return doc


def save(host,path):
    docs=[snapshot(w) for w in host.windows() if w.image or w.pending]
    target=Path(path).resolve()
    for doc in docs:
        for link in (doc,doc.get("comparison")):
            if link and Path(link["path"]).resolve()==target:
                raise ValueError("Choose a different file from the input binary.")
    data=dict(schema=SCHEMA,geometry=geometry(host),tabs=docs,
              active=max(0,min(host.tabs.currentIndex(),len(docs)-1)))
    body=json.dumps(validate(data),ensure_ascii=False,separators=(",",":")).encode()
    if len(body)>LIMIT:
        raise ValueError("Workspace exceeds 32 MiB. Save fewer tabs together.")
    atomic_write(path,body)


def apply(w,d):
    if w.package_view:
        w.package_view.mode.setCurrentText(d.get("mode","All evidence"))
        w.package_view.query.setText(d.get("query",""))
        return
    if d.get("rules"):
        w.custom_rules=True
        w.research.set_rule_result(saved_rules(d["rules"]))
        status=w.research.yara_status
        status.setText("Saved results · "+status.text())
    if d.get("trace"):
        w.research.trace=Trace.parse(json.dumps(d["trace"]),w.image.sha256)
        w.research.update_behavior(w.model.rows)
        if 0<=d["event"]<len(w.research.trace.events):
            w._replay(d["event"])
    if d["cursor"]:
        mode,value=d["cursor"]
        (w.go if mode=="va" else w._show_file)(value,remember=False)
    w.history=list(map(tuple,d["history"]))
    w.history_position=d["position"]
    w.symbol_filter.setText(d["filter"])
    w.research.mode.setCurrentText(d.get("triage_mode","Static triage"))
    w.research.query.setText(d.get("triage_filter",""))
    for tab,i in zip((w.code_tabs,w.inspect,w.research.tabs),d["views"]):
        tab.setCurrentIndex(i)
    for key,(sizes,geo) in d["layout"].items():
        w.tools.panels[key][0].setSizes(sizes)
        if geo:
            w.tools.toggle(key,geo)
    if d.get("comparison"):
        link=d["comparison"]
        w.start_compare(link["path"],expected=link["sha256"])
    w._refresh_actions()

