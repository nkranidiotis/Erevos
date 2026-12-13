
"""Export source-linked evidence as a standalone HTML report."""

from html import escape
from pathlib import Path


def _table(headers, rows):
    heading = "".join(f"<th>{escape(title)}</th>" for title in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(value))}</td>" for value in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{heading}</tr></thead><tbody>{body}</tbody></table>"


def export_report(path, image, listing, research, annotations):
    sections = [
        f"<h1>EREVOS analysis of {escape(image.name)}</h1>",
        _table(("Property", "Value"), (
            ("SHA-256", image.sha256), ("Architecture", image.arch), ("File bytes", len(image.data)),
            ("Image base", f"0x{image.image_base:X}"), ("Entry point", f"0x{image.entry:X}"),
        )),
        "<h2>Static overview</h2>",
        "<p>Imports and decoded call sites indicate possible capabilities. Runtime behavior is unverified.</p>",
        _table(("Category", "Interpretation", "API", "Evidence", "First call or import VA"),
               ((cat, msg, api, source, hex(va)) for cat, msg, api, source, va in research.findings)),
        _table(("Section", "Entropy (bits/byte)", "Sampled bytes", "File offset"),
               ((name, f"{value:.2f}", count, hex(offset)) for name, value, count, offset in research.entropy)),
        f"<h2>{image.format} sections</h2>",
        _table(("Name", "RVA", "File offset", "Mapped bytes"),
               ((row.name, f"0x{row.rva:X}", f"0x{row.raw_offset:X}", row.mapped_size) for row in image.sections)),
        "<h2>Selected code listing</h2>",
        _table(("VA", "File offset", "Bytes", "Instruction", "Local lift", "Comment"),
               ((f"0x{row.va:X}", f"0x{row.offset:X}", row.raw.hex(" ").upper(),
                 row.text, row.pseudo, annotations.comments.get(row.va, "")) for row in listing)),
    ]
    if getattr(image,"bindings",None):
        sections[2:2]=["<h2>Cross-function data flow</h2>",
            "<p>Inferred ABI bindings. Argument numbers refer to the caller when used as values.</p>",
            _table(("Caller","Call site","Target","Slot","Value","Bits","Origin"),
                   ((hex(root),hex(f.site),hex(f.target),f.role,f.expression,f.bits,hex(f.origin) if f.origin is not None else "")
                    for root,items in image.bindings.items() for f in items))]
    if getattr(image,"paths",None):
        scope="Partial" if image.paths_limited else "Bounded"
        sections[2:2]=["<h2>Possible behavior across functions</h2>",
            f"<p>{scope} index of direct calls and tail transfers. Argument values are inferred.</p>",
            _table(("Route","Interpretation","Call sites and argument evidence"),
                ((f.route(research.decoder.names),f.effect,f.detail()) for group in image.paths.values() for f in group))]
    if getattr(image,"triage",None):
        scope = "Partial scan" if image.triage["limited"] else "Bounded scan"
        sections[2:2] = [
            "<h2>Static triage</h2>",
            f"<p>{scope} of indexed strings and PE structure. Strings do not confirm activity. "
            "High entropy alone does not establish packing or maliciousness.</p>",
            _table(("Hash","Digest"), image.triage["hashes"].items()),
            _table(("Group","Finding","Value","Evidence","Hits","First file offset"),
                   (f.columns() for f in image.triage["rows"]))]
    if getattr(research, "source", None) and research.source.text:
        arm = image.arch.startswith("ARM")
        sections[-2:-2] = [
            "<h2>ARM pseudocode</h2><p>ARM register lift with inferred local control flow.</p>" if arm else "<h2>Reconstructed C-like pseudocode</h2>",
            "<p>Instruction-level translation with assembly for unsupported operations.</p>" if arm else "<p>Inferred types, arguments and returns. Verify against the instruction listing.</p>",
            f"<pre>{escape(research.source.text)}</pre>",
            "<h2>Register accesses</h2>" if arm else "<h2>Local register flow</h2><p>No path indicates missing local reachability. Indirect edges may be unknown.</p>",
            _table(("VA", "Analysis", "Register" if arm else "SSA value", "Evidence"),
                   ((hex(listing[i].va), kind, val, desc) for i,kind,val,desc in research.source.flow)),
            "<h2>Inferred types</h2>",
            _table(("VA", "Value", "Inferred type or control flow", "Evidence"),
                   ((hex(listing[i].va), name, kind, reason) for i, name, kind, reason in research.source.evidence)) ,
        ]
    if getattr(image,"classes",()):
        sections += ["<h2>MSVC inheritance</h2>",
            _table(("Complete object","Derived","Base","Depth","Location","Base descriptor"),
                   ((c.name,b.parent,b.name,b.depth,b.location,hex(b.descriptor))
                    for c in image.classes for b in c.bases))]
    if getattr(image,"vtables",()):
        sections += ["<h2>MSVC class metadata</h2>",
            _table(("Class","Table VA","Object offset","Slot","Method VA"),
                   ((name,hex(va),delta,i,hex(method)) for name,va,methods,delta in image.vtables
                    for i,method in enumerate(methods)))]
    assessment=getattr(research,"assessment",None)
    if assessment:
        sections[2:2]=["<h2>Behavior intelligence</h2>",f"<p>{escape(assessment.summary)}</p>",
            f"<p>{escape(' · '.join((assessment.scope,*assessment.limits)))}</p>",
            _table(("Basis","Category","Interpretation","Evidence","Review next"),
                ((l.basis,l.category,l.explanation," | ".join(f"{e.label} · {e.detail} ({e.space} {e.address:#x})"
                 for e in l.evidence),l.caveat) for l in assessment.leads))]
    if getattr(annotations,"prototypes",{}):
        sections += ["<h2>Analyst prototype overrides</h2>",
                     _table(("Function VA","Signature"), ((hex(va),sig.replace("function(",annotations.names.get(va,image.exports.get(va,f"sub_{va:X}"))+"(",1))
                             for va,sig in annotations.prototypes.items()))]
    if research.rule_result:
        rules = research.rule_result
        sections += [
            f"<h2>YARA · {rules.matches} matching rules</h2>",
            _table(("Rule", "Rule file", "String", "File offset"),
                   ((hit.name, hit.source, hit.identifier, f"0x{hit.offset:X}" if hit.offset is not None else "—")
                    for hit in rules.hits)),
        ]
        if rules.limited:
            sections.append("<p>Rule result display limit reached.</p>")
    if research.techniques:
        sections += [
            "<h2>ATT&amp;CK static candidates</h2>",
            _table(("Technique", "Evidence", "VA"),
                   ((f"{row.id} {row.label}", detail, f"0x{va:X}")
                    for row in research.techniques for detail, va in row.evidence)),
        ]
    if getattr(research,"inventory",None):
        inv = research.inventory
        sections += [
            "<h2>Function fingerprints</h2>",
            "<p>Hashes cover decoded listings. Normalized matches do not establish equivalent behavior.</p>",
            "<p>Partial function index.</p>" if inv.limited else "",
            _table(("VA","Name","Instructions","Byte SHA-256","Normalized SHA-256","Coverage"),
                   ((hex(p.va),annotations.names.get(p.va,p.name),len(p.rows),p.digest,p.normalized,
                     "Partial" if p.bounded else "Decoded") for p in inv.entries)),
        ]
    if research.comparison:
        comparison = research.comparison
        sections += [
            "<h2>Sample comparison</h2>",
            _table(("Reference SHA-256", "Candidate SHA-256"), ((comparison.reference, comparison.candidate),)),
            _table(("Section", "Reference", "Candidate", "Status"),
                   ((row.name, row.reference, row.candidate, row.status) for row in comparison.sections)),
            _table(("Artifact", "Shared", "Reference only", "Candidate only", "Overlap"),
                   ((name, shared, old, new, f"{ratio:.1%}" if ratio is not None else "—")
                    for name, shared, old, new, ratio in comparison.metrics)),
        ]
        if getattr(research,"pairs",()):
            sections += [
                "<h2>Function diff</h2>",
                "<p>Unpaired entries may be missed matches. Shape scores are heuristic.</p>",
                "<p>Partial comparison.</p>" if research.candidate_index.limited or research.inventory.limited else "",
                _table(("Status","Reference","Candidate","Pairing","Shape","Candidate byte SHA-256"),
                       ((p.status, f"{annotations.names.get(p.left.va,p.left.name)} · {p.left.va:X}" if p.left else "—",
                         f"{p.right.name} · {p.right.va:X}" if p.right else "—",p.basis,
                         f"{p.score:.1%}" if p.score is not None else "—",p.right.digest if p.right else "—") for p in research.pairs)),
            ]
    if getattr(annotations,"locals",{}):
        sections += ["<h2>Local aliases</h2>",_table(("Function VA","Original","Alias"),
                     ((hex(va),key,value) for va,names in annotations.locals.items() for key,value in names.items()))]
    if research.trace:
        sections += [
            "<h2>Imported recording</h2>",
            _table(("Time (ms)", "Source", "Event", "RVA", "Registers"),
                   ((row.time_ms, row.source, row.event, f"0x{row.rva:X}" if row.rva is not None else "—",
                     ", ".join(f"{key}={value}" for key, value in row.registers)) for row in research.trace.events)),
        ]
    if annotations.names:
        sections += ["<h2>Analyst symbol names</h2>",
                     _table(("VA", "Name"), ((f"0x{va:X}", name) for va, name in sorted(annotations.names.items())))]
    style = ("body{background:#12232e;color:#eef3f6;font:15px system-ui;margin:32px}"
             "table{border-collapse:collapse;max-width:100%;margin-bottom:24px}"
             "td,th{border:1px solid #536a76;text-align:left;padding:7px;overflow-wrap:anywhere}th{background:#203a48}")
    html = '<!doctype html><html lang="en"><meta charset="utf-8"><title>EREVOS report</title>'
    Path(path).write_text(f"{html}<style>{style}</style><main>{''.join(sections)}</main></html>", encoding="utf-8")
