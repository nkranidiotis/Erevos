"""Local signatures, editable by the analyst and propagated over one direct call."""
from collections import defaultdict
import re
from .winapi import Prototype
from .recovery import Recovery
from .switches import discover
from .dataflow import RegisterFlow

TYPE = r"(?:const +)?(?:(?:struct|unsigned|signed) +)?[A-Za-z_]\w*(?: *\*){0,3}"


def parse(value, name):
    if not isinstance(value,str) or len(value)>512 or "\n" in value or "\r" in value:
        raise ValueError("Use a single prototype of at most 512 characters.")
    m = re.fullmatch(r"("+TYPE+r") +"+re.escape(name)+r"\((.*)\);?",value.strip())
    if not m:
        raise ValueError("Keep the function name and provide a C-like return type.")
    args = []
    if m[2].strip() not in ("","void"):
        for n,raw in enumerate(m[2].split(","),1):
            arg = re.fullmatch(r"("+TYPE+r") *\barg"+str(n),raw.strip())
            if not arg or arg[1]=="void" or n>32:
                raise ValueError("Use consecutive names arg1, arg2, … and simple C types.")
            args.append(f"{arg[1].strip()} arg{n}")
    return Prototype(name,m[1],tuple(args),"analyst")


def infer(profile,image=None):
    rows = profile.rows
    if profile.bounded or len(rows)>384 or not rows:
        return None
    ids = {r.va:i for i,r in enumerate(rows)}
    edges, incoming = {},defaultdict(list)
    for i,r in enumerate(rows):
        if r.flow in ("branch","jump") and r.target in ids:
            edges[i] = ids[r.target]
            incoming[edges[i]].append(i)
    switches = discover(rows,None,edges,ids,incoming)
    wide = profile.arch=="x64"
    rec = Recovery(rows,edges,switches,wide,getattr(image,"is_sysv",False))
    from .leaf_types import summarize
    summary=summarize(rows,profile.arch,rec.abi)
    if summary:
        result,params,_,_=summary
        return Prototype(profile.name,result,tuple(params.split(", ")),"inferred")
    if not rec.params or len(rec.params)>12 or max(rec.params)!=len(rec.params):
        return None
    facts = RegisterFlow(rows,edges,switches,wide,image)
    if not facts.return_type:
        return None
    args = []
    for n,bits in sorted(rec.params.items()):
        if n in rec.pointer:
            kind,target = rec.pointer[n]
            text = ("void" if kind in ("struct","union") else target)+" *"
        else:
            text = rec.parameter(n,bits).rsplit(" ",1)[0]
        args.append(f"{text} arg{n}")
    return Prototype(profile.name,facts.return_type,tuple(args),"inferred")


def prepare(image,index):
    image.local_profiles = {p.va:p for p in index.entries}
    image.local_cache = {}
    image.prototype_edits = {}


def get(image, va):
    if not image:
        return None
    edit = getattr(image,"prototype_edits",{}).get(va)
    if edit:
        profile = getattr(image,"local_profiles",{}).get(va)
        return Prototype(profile.name if profile else f"sub_{va:X}", edit.result, edit.args, "analyst")
    profile = getattr(image,"local_profiles",{}).get(va)
    if not profile:
        return None
    if va not in image.local_cache:
        image.local_cache[va] = infer(profile,image)
    return image.local_cache[va]


def direct(rows,image):
    result = {}
    for row in rows:
        if row.flow=="call" and row.target is not None and row.target not in result:
            result[row.target] = get(image,row.target)
            if len(result)>=24:
                break
    return result

