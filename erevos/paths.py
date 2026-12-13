"""Bounded direct call paths and interprocedural argument evidence."""
from dataclasses import dataclass, replace
from collections import defaultdict,deque
import re
from .research import capability


@dataclass(frozen=True)
class PathFact:
    category: str
    effect: str
    api: str
    functions: tuple
    sites: tuple
    argument: str = ""
    value: str = ""
    origin: int | None = None

    def route(self, names):
        return " → ".join([names.get(x,hex(x)) for x in self.functions]+[self.api])

    def detail(self):
        sites = " → ".join(hex(x) for x in self.sites)
        if self.argument:
            return f"{sites} · {self.argument} ← {self.value!r} at {self.origin:#x}"
        return sites


MAX_ROUTES=4096
MAX_HOPS=200_000
MAX_PER_ROOT=32


def prepare(decoder,index):
    from .interflow import Engine,bind,parameters
    engine=Engine(decoder,index)
    engine.run()
    image=decoder.image
    parents=defaultdict(list)
    facts=defaultdict(list)
    queue=deque()
    limited=engine.limited
    allocated=defaultdict(int)
    total=hops=attempts=0

    def enqueue(funcs,sites,api,effect,values):
        nonlocal total,hops,limited
        root=funcs[0]
        if total>=MAX_ROUTES or allocated[root]>=MAX_PER_ROOT or hops+len(sites)>MAX_HOPS:
            limited=True
            return
        total+=1
        hops+=len(sites)
        allocated[root]+=1
        queue.append((funcs,sites,api,effect,values))

    for root,calls in engine.calls.items():
        for call in calls:
            api=image.imports.get(call.target)
            # Indexed PLT stubs also have a listing. Their tail jump to the
            # same import slot is a forwarding detail, not another API use.
            stub=image.imports.get(root)
            if api and stub and call.tail and (stub.library,stub.symbol)==(api.library,api.symbol):
                continue
            if not api and call.target in engine.profiles:
                parents[call.target].append((root,call))
            if api and (effect:=capability(api)):
                values=[]
                for name,val in zip(parameters(image,api),call.args):
                    if name in ("path","mode","node","service","url","server","object") or re.search(r"\b(?:LPC[AW]?STR|LP[AW]?STR|PCWSTR|PCSTR)\b",name):
                        values.append((name,val))
                enqueue((root,),(call.site,),api,effect,values)

    while queue:
        funcs,sites,api,(category,effect),values=queue.popleft()
        fact=PathFact(category,effect,api.symbol,funcs,sites)
        for arg,v in values:
            if v and v.kind=="string":
                fact=replace(fact,argument=arg,value=v.data,origin=v.origin)
                break
        facts[funcs[0]].append(fact)
        for caller,call in parents[funcs[0]]:
            attempts+=1
            if total>=MAX_ROUTES or hops>=MAX_HOPS or attempts>MAX_HOPS:
                limited=True
                break
            if allocated[caller]>=MAX_PER_ROOT:
                limited=True
                continue
            if caller in funcs:continue
            updated=[(name,bind(v,call.args)) for name,v in values]
            enqueue((caller,)+funcs,(call.site,)+sites,api,(category,effect),updated)
    image.paths=dict(facts)
    image.paths_limited=limited
    entries=[]
    for p in index.entries:
        paths=facts.get(p.va,())
        if (len(paths)==1 and len(paths[0].sites)>1 and not p.suggestion and
                not p.export and not p.bounded and p.name.startswith("sub_") and
                len(p.rows)<=40 and sum(r.flow=="call" for r in p.rows)==1):
            path=paths[0]
            p=replace(p,suggestion="via_"+path.api,reason=path.route(decoder.names)+" · "+path.detail())
        entries.append(p)
    return replace(index,entries=tuple(entries))

