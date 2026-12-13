"""Batch analysis. Each input produces one JSON line or one HTML document."""
import argparse
import json
from pathlib import Path
import sys
from . import sdk
from .brief import markup


def main(args=None):
    p=argparse.ArgumentParser(prog="python -m erevos.cli")
    p.add_argument("files",type=Path,nargs="+")
    p.add_argument("--limit",type=int,default=8,choices=range(101),metavar="0..100")
    p.add_argument("--address",type=lambda s:int(s,0),help="Indexed native VA")
    p.add_argument("--out",type=Path,help="Directory for new files, existing files are preserved")
    p.add_argument("--html",action="store_true")
    p.add_argument("--case",help="Save summaries to this case")
    p.add_argument("--db",type=Path)
    a=p.parse_args(args)
    if a.html and not a.out:
        p.error("--html requires --out")
    if bool(a.case)!=bool(a.db):
        p.error("Use --case and --db together")
    if a.db and any(a.db.resolve()==f.resolve() for f in a.files):
        p.error("Choose a separate database")
    if a.out:
        a.out.mkdir(parents=True,exist_ok=True)
    cases=sdk.Cases(a.db) if a.db else None
    status=0
    for path in a.files:
        try:
            result=sdk.load(path)
            report=sdk.summarize(result,a.limit,a.address)
            body=markup(report) if a.html else json.dumps(report,ensure_ascii=True)
            if a.out:
                dest=a.out/(path.name+"-"+report["sha256"][:12]+(".html" if a.html else ".json"))
                with dest.open("x",encoding="utf8") as file:
                    file.write(body)
            else:
                print(body)
            if cases:
                for f in report["functions"] or [dict(name=report["file"],overview=report.get("overview","Package"))]:
                    cases.save(a.case,result[0],f)
        except Exception as exc:
            status=1
            print(json.dumps(dict(file=str(path),error=str(exc))),file=sys.stderr)
        finally:
            result=None
    return status


if __name__=="__main__":
    sys.exit(main())
