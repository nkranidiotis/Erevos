"""Static, address-linked function summaries and typed graph edges."""
import re
from .research import capability


def describe_code(code):
    """Describe visible structure without guessing an application-level intent."""
    notes=[]
    switch=re.search(r"\bswitch\s*\(([\w.]+)\)",code)
    if switch:
        cases=len(re.findall(r"^\s*case\s+",code,re.M))
        notes.append(f"Dispatches on {switch[1]} ({cases} case labels in this function).")
    if re.search(r"\b(?:for|while)\s*\(",code):
        notes.append("Contains a reconstructed loop.")
    fields=list(dict.fromkeys(re.findall(r"\b\w+->\w+",code)))
    if fields:
        notes.append("References record fields "+", ".join(fields[:4])+".")
    arrays=list(dict.fromkeys(re.findall(r"\b\w+\[[\w +*-]+\]",code)))
    if arrays:
        notes.append("Indexed expressions include "+", ".join(arrays[:3])+".")
    values=list(dict.fromkeys(re.findall(r"^\s*return\s+([^;\n]{1,120});",code,re.M)))
    if len(values)==1:
        notes.append("Reconstructed return expression · "+values[0])
    elif values:
        notes.append("Return paths include "+", ".join(values[:3])+".")
    return " ".join(notes)



def explain(decoder, start, rows, source):
    image = decoder.image
    edges, effects, limits = [], [], []
    def link(a, b, kind, label):
        edges.append(dict(origin=a, destination=b, kind=kind, label=label))

    for a,b,value,kind in source.links:
        link(rows[a].va, rows[b].va, kind, value)
    unknown = 0
    for i,r in enumerate(rows):
        if i in source.unreached:
            continue
        if r.flow == "call":
            api = image.imports.get(r.target)
            label = api.symbol if api else decoder.names.get(r.target, r.reference)
            if r.target is None:
                unknown += 1
            link(r.va, r.target, "call", label or "Unresolved call")
            effect = capability(api) if api else None
            if effect:
                effects.append((r.va, effect[1]))
        if r.data_reference is not None:
            link(r.va,r.data_reference,"string",r.reference)
    for f in getattr(image,"bindings",{}).get(start,()):
        if f.origin is not None:
            link(f.origin,f.site,"argument",f"{f.role} ← {f.expression}")
        link(f.site,f.target,"binding",f"{f.role} = {f.expression}")
    for path in getattr(image,"paths",{}).get(start,()):
        if len(path.sites)==1 and any(a==path.sites[0] for a,_ in effects):
            continue
        effects.append((path.sites[0],path.effect+" via "+path.route(decoder.names)))
        for a,b in zip(path.sites,path.sites[1:]):
            link(a,b,"path",path.api)
    if unknown:
        limits.append(f"{unknown} unresolved call site{'' if unknown==1 else 's'}")
    if any(k=="Limit" for _,k,_,_ in source.flow):
        limits.append("Register analysis incomplete")
    if source.unreached:
        limits.append(f"{len(source.unreached)} instruction{'' if len(source.unreached)==1 else 's'} without a local path")
    fallback = source.text.count("asm(") + source.text.count("asm (")
    if fallback:
        limits.append(f"{fallback} assembly fallback{'' if fallback==1 else 's'}")
    if getattr(image,"paths_limited",False):
        limits.append("Partial call index")
    signature = next((s.strip() for s in source.text.splitlines() if "(" in s and not s.strip().startswith(("//","/*","#"))),"")
    if not effects:
        limits.append("No mapped API effect in the indexed scope")
    basis = "Partial" if limits else "Corroborated" if len(set(a for a,_ in effects))>1 else "Single site"
    purpose=describe_code(source.text)
    if effects:
        purpose=" ".join(dict.fromkeys(b for _,b in effects[:2]))+" "+purpose
    return dict(purpose=purpose.strip() or "Purpose undetermined. Inspect the instruction listing.",
                name=decoder.names.get(start,hex(start)), address=start, signature=signature,
                instructions=len(rows), basis=basis, limits=limits, edges=edges,
                effects=[dict(site=a, description=b) for a,b in dict.fromkeys(effects)],
                returns=[dict(site=rows[i].va, type=v, value=d) for i,k,v,d in source.flow if k=="Return"],
                scope="Bounded static inference. Runtime behavior and types are unverified.")
