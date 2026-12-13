"""Offline explanations of bounded static observations. No scoring or sample execution."""
from collections import defaultdict
from bisect import bisect_right
from dataclasses import dataclass
from .research import capability

SCOPE="Static hypotheses only. Execution, success and malicious intent remain unverified."
LIMIT=160
LEVELS=("Data flow","Argument","Same function","Call site","String reference","Context","Import only")


@dataclass(frozen=True)
class Evidence:
    label:str
    detail:str
    space:str
    address:int


@dataclass(frozen=True)
class Lead:
    basis:str
    category:str
    explanation:str
    caveat:str
    evidence:tuple
    functions:tuple=()


@dataclass(frozen=True)
class Assessment:
    summary:str
    leads:tuple
    limits:tuple
    scope:str=SCOPE


# Require a return from the first API in the specific argument of the second.
LINKS=(
    (("CreateFileA","CreateFileW"),("ReadFile",),"Filesystem","May read through a handle returned by a file or device open."),
    (("CreateFileA","CreateFileW"),("WriteFile",),"Filesystem","May write through a handle returned by a file or device open."),
    (("LoadLibraryA","LoadLibraryW"),("GetProcAddress",),"Loader","May resolve an exported function from a module loaded at runtime."),
    (("InternetOpenUrlA","InternetOpenUrlW"),("InternetReadFile",),"Network","May read response data from a URL opened through WinINet."),
    (("WinHttpConnect",),("WinHttpOpenRequest",),"Network","May prepare an HTTP request for the selected server."),
    (("WinHttpOpenRequest",),("WinHttpSendRequest",),"Network","May submit the HTTP request created by this code."),
    (("WinHttpOpenRequest",),("WinHttpReceiveResponse","WinHttpReadData"),"Network","May receive a response for the prepared HTTP request."),
    (("CreateServiceA","CreateServiceW"),("StartServiceA","StartServiceW"),"Service","May request startup of a newly registered service."),
)
PAIRS={(a,b):(group,msg) for left,right,group,msg in LINKS for a in left for b in right}
CONTEXTS=(
    ("Network","Filesystem","Network and file operations share a function.","Check the buffer and handle arguments before inferring a transfer."),
    ("Filesystem","Process","File operations and process creation share a function.","Compare the paths. The file may be unrelated to the process."),
    ("Registry","Process","Registry and process operations share a function.","Check the key, value and program separately. Persistence is unconfirmed."),
)


def _call(f):
    return Evidence("API call",f.api,"va",f.sites[-1])


def _route(f):
    indices=list(range(len(f.sites)-1))
    if len(indices)>6:indices=indices[:3]+indices[-3:]
    return tuple(Evidence(f"Hop {i+1}/{len(f.sites)}",f"To function {f.functions[i+1]:#x}","va",f.sites[i]) for i in indices)


def _group(f):
    return tuple(dict.fromkeys((f.functions[0],f.functions[-1])))


def assess(image,rules=None,techniques=()):
    triage=image.triage
    limits=[]
    if triage["limited"]:limits.append("Partial indicator scan")
    if image.paths_limited:limits.append("Partial call graph or unresolved transfers")
    if rules is None:limits.append("YARA unavailable")
    elif rules.limited:limits.append("Partial YARA results")
    buckets={k:[] for k in LEVELS}
    def add(lead):
        bucket=buckets[lead.basis]
        if len(bucket)<LIMIT:bucket.append(lead)
        elif "Lead limit reached" not in limits:limits.append("Lead limit reached")

    # A wrapper is another route to a site, not another observation.
    calls={}
    args={}
    for group in image.paths.values():
        for f in group:
            site=f.sites[-1]
            if site not in calls or len(f.sites)<len(calls[site].sites):calls[site]=f
            if f.argument and f.origin is not None:
                key=(site,f.origin,f.argument,f.value)
                if key not in args or len(f.sites)<len(args[key].sites):args[key]=f
    strings={s.va:s for s in image.strings()}
    refs={}
    xrefs=defaultdict(list)
    for p in getattr(image,"local_profiles",{}).values():
        for r in p.rows:
            if r.data_reference not in strings:continue
            refs[r.va]=r.data_reference
            hit=strings[r.data_reference]
            group=xrefs[hit.offset]
            if len(group)<4:group.append((p.va,r.va,hit))
    starts=sorted(xrefs)
    matched_offsets=set()
    covered=set()
    grouped=defaultdict(dict)
    for site,f in sorted(calls.items()):
        grouped[f.functions[-1]].setdefault(f.category,f)
    connections={}
    for bindings in getattr(image,"bindings",{}).values():
        for b in bindings:
            if b.role!="arg1" or b.expression!="WinHttpConnect()" or b.bits!=image.pointer_size*8:continue
            src,dst=calls.get(b.origin),calls.get(b.site)
            if (src and dst and src.api=="WinHttpConnect" and dst.api=="WinHttpOpenRequest"
                    and src.functions[-1]==dst.functions[-1]):
                connections[b.site]=src
    for bindings in getattr(image,"bindings",{}).values():
        for b in bindings:
            if b.role!="arg1" or b.site not in calls or b.origin not in calls:continue
            src,dst=calls[b.origin],calls[b.site]
            pair=PAIRS.get((src.api,dst.api))
            if not pair or b.expression!=src.api+"()" or b.bits!=image.pointer_size*8:continue
            target=image.imports.get(b.target)
            if not target or target.symbol!=dst.api:continue
            group,msg=pair
            ev=(_call(src),Evidence("Return → arg1",f"{src.api}() → {dst.api}","va",b.site))
            related=(src,dst)
            server=connections.get(b.origin)
            if server and dst.api=="WinHttpSendRequest" and src.functions[-1]==dst.functions[-1]:
                ev=(_call(server),Evidence("Return → arg1","WinHttpConnect() → WinHttpOpenRequest","va",b.origin),ev[1])
                msg="May send an HTTP request using the selected connection and request handles."
                related=(server,src,dst)
            # Attach literals only from these exact calls. A wrapper may
            # have several callers with entirely different strings.
            for f in related:
                if f.argument and f.origin is not None and len(f.sites)==1:
                    param=f.argument.split()[-1].lstrip("*")
                    msg+=f" {param} ≈ {f.value!r}."
                    ev+=(Evidence(param,f.value,"va",f.origin),)
            add(Lead("Data flow",group,msg,"Inferred handle flow. Check error handling and branch conditions.",
                     ev,tuple(dict.fromkeys((src.functions[-1],dst.functions[-1])))))
            covered.update((b.site,b.origin))

    for f in sorted(args.values(),key=lambda x:(len(x.sites),x.sites[-1],x.origin)):
        ev=[_call(f),Evidence("String origin",f.value,"va",f.origin),*_route(f)]
        hit=strings.get(refs.get(f.origin))
        if hit and hit.text[:160]==f.value:
            matched_offsets.add(hit.offset)
            ev.append(Evidence("String bytes",hit.encoding,"file",hit.offset))
        name=f.argument.split()[-1].lstrip("*")
        message=f"{f.effect.rstrip('.')} with {name} {f.value!r}."
        caveat="Verify the argument at the call site. A constant can be a default or test value."
        if len(f.value)==160:caveat+=" Only the first 160 characters are shown."
        if len(f.sites)>7:caveat+=" Middle hops omitted here. See Call paths."
        add(Lead("Argument",f.category,message,caveat,tuple(ev),_group(f)))
        covered.add(f.sites[-1])

    for owner,cats in sorted(grouped.items()):
        for a,b,msg,why in CONTEXTS:
            if a in cats and b in cats:
                add(Lead("Same function",a+" + "+b,msg,why+" Branches may be exclusive.",
                         (_call(cats[a]),_call(cats[b])),(owner,)))
    for site,f in sorted(calls.items()):
        if site not in covered:
            add(Lead("Call site",f.category,f.effect,"Target arguments or downstream effects remain unresolved.",
                     (_call(f),),(f.functions[-1],)))

    # For decoded indicators the file offset identifies the parent token only.
    # Never assume that the decoded length equals the encoded byte length.
    hits=[h for h in rules.hits if h.offset is not None and h.size] if rules else []
    correlated=set()
    observations=sorted(triage["rows"],key=lambda o:(not o.context.endswith(" token"),o.group=="Review",o.offset))
    for o in observations:
        if o.group=="Review":continue
        decoded=o.context.endswith(" token")
        width=1
        if not decoded and o.context in ("ascii","utf-16le"):
            width=len(o.value)*(2 if o.context=="utf-16le" else 1)
        matched=[h for h in hits if h.offset<o.offset+width and o.offset<h.offset+h.size][:3]
        if not matched and not decoded and o.offset in matched_offsets:continue
        ev=[Evidence(o.kind,o.value,"file",o.offset)]
        for h in matched:
            correlated.add((h.name,h.offset))
            ev.append(Evidence("YARA overlap",h.name,"file",h.offset))
        if matched:
            message=f"{o.kind} {o.value!r} shares source bytes with a YARA match."
        elif decoded:
            message=f"{o.kind} {o.value!r} appears after decoding a {o.context}."
        else:
            message=f"{o.kind} text found in the file: {o.value!r}."
        owners=[]
        index=bisect_right(starts,o.offset)-1
        if index>=0:
            for owner,site,hit in xrefs[starts[index]]:
                stride=2 if hit.encoding=="utf-16le" else 1
                delta=o.offset-hit.offset
                if delta%stride or delta+width>len(hit.text)*stride:continue
                if decoded:
                    if not o.context.endswith(hit.encoding+" token"):continue
                elif hit.encoding!=o.context or not hit.text.startswith(o.value,delta//stride):continue
                owners.append(owner)
                ev.append(Evidence("Code reference",f"String at VA {hit.va:#x}","va",site))
        if owners:
            add(Lead("String reference",o.group,message+" Code references the containing string.",
                     "Check the consumer. A reference does not establish how the value is used.",
                     tuple(ev),tuple(dict.fromkeys(owners))))
        else:
            add(Lead("Context",o.group,message,"String evidence alone cannot establish use. Check code references.",tuple(ev)))
    for t in techniques:
        ev=tuple(Evidence("ATT&CK candidate",reason,"va",va) for reason,va in t.evidence[:6])
        if ev:add(Lead("Context","ATT&CK",f"{t.id} · {t.label}","File-level candidate only. These artifacts may be unrelated.",ev))
    for o in observations:
        if o.group=="Review":
            add(Lead("Context","Structure",f"{o.kind} · {o.value}. {o.context}.",
                     "Inspect the bytes and section purpose. This feature can also occur in benign software.",
                     (Evidence(o.kind,o.value,"file",o.offset),)))
    seen=set()
    for h in hits:
        if h.name in seen or (h.name,h.offset) in correlated:continue
        seen.add(h.name)
        add(Lead("Context","YARA",f"Rule {h.name} matched file bytes.","Review the rule and its source. A match does not prove execution.",
                 (Evidence("Rule source",h.source,"file",h.offset),)))
    classified={f.api for f in calls.values()}
    for api in image.imports.values():
        if api.symbol in classified or not (cap:=capability(api)):continue
        classified.add(api.symbol)
        add(Lead("Import only",cap[0],f"{api.symbol} is imported.","No matching call in the bounded flow index.",
                 (Evidence("Import",api.label,"va",api.va),)))

    buckets["Data flow"].sort(key=lambda lead:-sum(e.label=="Return → arg1" for e in lead.evidence))
    # Reserve representative rows for each evidence class before filling the budget.
    selected=[item for group in buckets.values() for item in group[:4]]
    rest=[item for group in buckets.values() for item in group[4:]]
    if len(selected)+len(rest)>LIMIT and "Lead limit reached" not in limits:limits.append("Lead limit reached")
    selected.extend(rest[:LIMIT-len(selected)])
    selected.sort(key=lambda l:LEVELS.index(l.basis))
    summary=[]
    categories=set()
    for lead in selected:
        if lead.basis in ("String reference","Context","Import only"):break
        if lead.category in categories:continue
        categories.add(lead.category)
        summary.append(lead.explanation)
        if len(summary)==2:break
    if not summary:
        summary=["No classified call in the bounded flow index."]
        if selected:summary.append(selected[0].explanation)
        else:summary.append("No correlated evidence found. Safety is unknown.")
    return Assessment(" ".join(summary),tuple(selected),tuple(limits))



def android(package):
    """Match manifest declarations with referenced API families, never runtime calls."""
    perms={v for group,_,v,_ in package.rows if group=="Permissions"}
    methods=[(owner,method,src) for group,method,owner,src in package.rows if group=="Methods"]
    result=[]
    def add(label,message,detail):
        result.append(("Intelligence",label,message,detail))
    for permission,prefixes,category,action in (
        ("INTERNET",("java.net.","javax.net.","okhttp3."),"Network","communicate over a network"),
        ("CAMERA",("android.hardware.Camera","android.hardware.camera2."),"Camera","use the camera"),
        ("RECORD_AUDIO",("android.media.AudioRecord","android.media.MediaRecorder"),"Audio","capture audio"),
        ("ACCESS_FINE_LOCATION",("android.location.","com.google.android.gms.location."),"Location","access location services")):
        if "android.permission."+permission not in perms:continue
        ref=next(((o,m,s) for o,m,s in methods if o.startswith(prefixes)),None)
        if ref:
            owner,method,source=ref
            add(category,f"May {action}. Permission and a related method ID coexist.",
                f"{permission} · {owner}.{method} · {source}. No call or grant verified.")
    urls=[(v,s) for g,k,v,s in package.rows if g=="Network" and k=="URL"]
    if urls:
        add("URL strings",f"{len(urls)} URL observation{'s' if len(urls)>1 else ''} · {urls[0][0]}",
            urls[0][1]+" · No destination or request verified.")
    exposed=[v for g,k,v,s in package.rows if g=="Components" and s.lower()=="exported = true"]
    if exposed:
        add("Components",f"{len(exposed)} explicitly exported components. Review {exposed[0]}.",
            "AndroidManifest.xml · Check permission guards and intent filters.")
    if any(g=="Native" for g,*_ in package.rows):
        add("Native code","The package includes native libraries.","Open Native and inspect the ELF code separately.")
    if not result:add("Scope","No matching declaration combinations.","Coverage is limited. Safety is unknown.")
    return result
