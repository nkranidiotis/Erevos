"""Static operations shared by the desktop researcher and serial batch jobs."""
import json
from pathlib import Path
import re
import secrets
from . import sdk
from .brief import markup
from .research import scan_source


def fingerprint(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError("Select regular files.")
    st=path.stat()
    return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns


def check(pair):
    path,stamp=pair
    if fingerprint(path)!=stamp:
        raise ValueError("Input changed. Start a new session.")
    return path


def make_rule(name,literals):
    import yara
    if not isinstance(name,str) or not re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]{0,62}",name):
        raise ValueError("Choose a short YARA identifier.")
    if not isinstance(literals,list) or not 1<=len(literals)<=8 or not all(
            isinstance(s,str) and re.fullmatch(r"[ -~]{4,128}",s) and s.strip() for s in literals):
        raise ValueError("Use 1–8 ASCII markers of 4–128 characters.")
    if len(set(literals))!=len(literals):
        raise ValueError("Duplicate markers.")
    strings="\n".join(f"        $m{i} = {json.dumps(s)} ascii wide" for i,s in enumerate(literals))
    source=f"rule {name} {{\n    strings:\n{strings}\n    condition:\n        all of them\n}}\n"
    try:
        yara.compile(source=source,includes=False)
    except yara.Error:
        raise ValueError("YARA validation failed.") from None
    return source


def save(folder,prefix,suffix,body):
    path=folder/(prefix+"-"+secrets.token_hex(5)+"."+suffix)
    with path.open("x",encoding="utf8") as out:
        out.write(body)
    return path.name


def write_report(folder,key,report,fmt):
    if fmt not in ("html","json"):
        raise ValueError("Choose html or json.")
    return save(folder,key,fmt,markup(report) if fmt=="html" else json.dumps(report,indent=2))


def rule_data(result):
    if result is None:
        return None
    return dict(matches=result.matches,limited=result.limited or len(result.hits)>100,
                hits=[dict(rule=h.name,offset=h.offset,size=h.size) for h in result.hits[:100]])


def batch_item(folder,key,pair,rule,fmt):
    result=sdk.load(check(pair))
    check(pair)
    report=sdk.summarize(result,limit=4)
    native=len(result)>1
    findings=rule_data(result[3]) if native else None
    report["bundled_yara"]=findings
    if rule:
        if native:
            try:
                findings=rule_data(scan_source(result[0],*rule))
                report["selected_yara"]=findings
            except Exception:
                findings=None
                report["warnings"].append("Selected YARA scan failed or timed out.")
        else:
            report["warnings"].append("Selected YARA scan skipped for package inventory.")
    report["indicator_count"]=len(result[0].triage["rows"]) if native else None
    return dict(sample=key,status="done",file=report["file"],sha256=report["sha256"],
                format=report["format"],overview=report.get("overview","Package inventory")[:800],
                indicators=report["indicator_count"],warnings=report["warnings"][:5],
                matches= findings["matches"] if findings is not None else None,
                report=write_report(folder,key,report,fmt))


def compare(a,b):
    def features(w):
        return dict(imports={x.symbol for x in w.image.imports.values()},
                    indicators={x.value[:256] for x in w.image.triage["rows"] if x.group=="Network"},
                    techniques={x.id for x in w.research.techniques})
    left,right=features(a),features(b)
    result={}
    for key,x in left.items():
        y=right[key]
        result[key]={label:dict(count=len(group),examples=sorted(group)[:25])
                     for label,group in (("shared",x&y),("first_only",x-y),("second_only",y-x))}
    return result
