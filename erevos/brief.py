"""Self-contained analyst briefing shared by desktop and CLI."""
from html import escape


def markup(report):
    def e(v):
        return escape(str(v))
    def table(labels, rows):
        def row(tag, values):
            return "<tr>"+"".join(f"<{tag}>{e(v)}</{tag}>" for v in values)+"</tr>"
        return '<table cellspacing="0" cellpadding="4" width="100%"><thead>'+row('th',labels)+'</thead>'+''.join(row('td',r) for r in rows)+'</table>'
    out=["""<!DOCTYPE html><html><head><meta charset="utf-8"><style>
    body{color:#172938;font-family:'Segoe UI',sans-serif;font-size:10pt}
    h1,h2{color:#11665d}h3{color:#28435b}th{background:#20394b;color:white;text-align:left}
    td{border-bottom:1px solid #cad7df} table{border-collapse:collapse}
    pre{background:#eef4f7;white-space:pre-wrap;font-size:9pt}
    </style></head><body><h3>EREVOS &nbsp; / &nbsp; STATIC ANALYSIS</h3>""",
        f"<h1>{e(report['file'])}</h1><p>{e(report['format'])} · {e(report.get('architecture',report.get('package','')))}</p>",
        f"<p>SHA-256 &nbsp; {e(report['sha256'])}</p><h2>Executive summary</h2>",
        f"<p>{e(report.get('overview','Package inventory only'))}</p>",
        "<p>Static evidence only. Runtime behavior and reconstructed types are unverified.</p>"]
    out.extend(f"<p>{e(w)}</p>" for w in report.get("warnings",[]))
    if report.get("assessment"):
        out.extend(["<h2>Unverified analyst hypothesis</h2>","<p>"+e(report["assessment"])+"</p>"])
    for key,title in (("bundled_yara","Bundled YARA"),("selected_yara","Selected YARA")):
        scan=report.get(key)
        if scan:
            out.append(f"<h2>{title} · {scan['matches']} matches</h2>")
            out.append(table(["Rule","File offset","Length"],((x["rule"],x["offset"],x["size"]) for x in scan["hits"])))
            if scan["limited"]:
                out.append("<p>Partial hit list.</p>")
    if report.get("rows"):
        out.append(f"<p>Showing {len(report['rows'])} of {report['total_rows']} records.</p>")
        out.append(table(["Group","Item","Value","Source"],report["rows"]))
    if report.get("indicators"):
        out.append("<h2>Indicators · first 500 at most</h2>"+table(
            ["Group","Finding","Value","Basis","Hits","Offset"],report["indicators"]))
    if "total_functions" in report:
        out.append(f"<p>Included {len(report['functions'])} of {report['total_functions']} indexed functions.</p>")
    for f in report["functions"]:
        out.extend([f"<h2>{e(f['name'])} · {f['address']:#x}</h2>",
                    f"<p>{e(f['basis'])} · {f['instructions']} instructions</p>"])
        out.append(f"<p>{e(f['purpose'])}</p>")
        out.extend(f"<p>{x['site']:#x} · {e(x['description'])}</p>" for x in f["effects"])
        out.extend(f"<p>Review · {e(v)}</p>" for v in f["limits"])
        if f["edges"]:
            out.append(f"<h3>Evidence · first {min(100,len(f['edges']))} of {len(f['edges'])}</h3>")
            out.append(table(["From","To","Relation","Value"],((hex(x["origin"]),hex(x["destination"]) if x["destination"] is not None else "?",x["kind"],x["label"]) for x in f["edges"][:100])))
        out.append("<h3>Reconstructed code</h3><pre>"+e(f["code"])+"</pre>")
    return "".join(out)+"</body></html>"


def pdf(report, path):
    from PyQt6.QtCore import QSaveFile,QIODevice
    from PyQt6.QtGui import QPdfWriter,QTextDocument,QPageSize
    out=QSaveFile(str(path))
    if not out.open(QIODevice.OpenModeFlag.WriteOnly):
        raise OSError(out.errorString())
    writer=QPdfWriter(out)
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setResolution(96)
    writer.setTitle("EREVOS · "+report["file"])
    doc=QTextDocument()
    doc.setHtml(markup(report))
    doc.print(writer)
    del writer
    if out.size()<500 or not out.commit():
        raise OSError("Could not write PDF")
