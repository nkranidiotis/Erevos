"""Structured ARM pseudocode. Retain every original instruction in Lift."""
from collections import defaultdict
import re
from .decompile import Source,identifier
from . import arm_patterns


def abi_register(typ,wide,index):
    typ=typ.removeprefix("const ").strip()
    if typ=="void":return None
    if index>=(8 if wide else 4):raise ValueError("Only register arguments are supported.")
    if typ.endswith("*") or typ in ("size_t","uintptr_t","intptr_t"):
        return ("x" if wide else "r")+str(index)
    if typ in ("uint64_t","int64_t"):
        if not wide:raise ValueError("ARM32 register pairs are unsupported.")
        return "x"+str(index)
    if not re.fullmatch(r"u?int(?:8|16|32)_t|(?:unsigned |signed )?(?:int|short|char)|bool",typ):
        raise ValueError("Use fixed-width integers, pointers or a void return.")
    return ("w" if wide else "r")+str(index)


def abi_signature(edit,wide):
    args=[abi_register(arg.rsplit(" ",1)[0],wide,n) for n,arg in enumerate(edit.args)]
    if None in args:raise ValueError("A parameter cannot be void.")
    return abi_register(edit.result,wide,0),args


def records(rows,inputs,wide):
    """Infer fields only before control transfers or writes to the base."""
    live=set(inputs.values())
    groups=defaultdict(list)
    for i,r in enumerate(rows):
        if r.flow!="fallthrough" or r.mnemonic.startswith("it"):break
        m=re.fullmatch(r"([xwr]\d+), \[([xr]\d+)(?:, #(0x[\da-f]+|\d+))?\]",r.operands)
        if m and m[2] in live and r.mnemonic in ("ldr","str","ldrb","strb","ldrh","strh"):
            reg,base,offset=m.groups()
            size={"b":1,"h":2}.get(r.mnemonic[-1],8 if reg.startswith("x") else 4)
            off=int(offset or "0",0)
            groups[int(base[1:])].append((off,size,i,reg,r.mnemonic.startswith("ld")))
        pair=re.fullmatch(r"([xwr]\d+), ([xwr]\d+), \[([xr]\d+)(?:, #(0x[\da-f]+|\d+))?\]",r.operands)
        if pair and pair[3] in live and r.mnemonic in ("ldp","stp","ldrd","strd"):
            a,b,base,offset=pair.groups()
            size=8 if a.startswith("x") else 4
            off=int(offset or "0",0)
            for pos,reg in enumerate((a,b)):
                groups[int(base[1:])].append((off+pos*size,size,i,reg,r.mnemonic.startswith("ld")))
        for reg in r.writes:
            live.discard(reg)
            if wide and reg.startswith("w"):live.discard("x"+reg[1:])
    layouts,changes,tags=[],{},{}
    for n,uses in groups.items():
        fields=sorted({(off,size) for off,size,*_ in uses})
        if len(fields)>64 or any(off>4096 or off%size for off,size in fields):continue
        if any(a+size>b for (a,size),(b,_) in zip(fields,fields[1:])):continue
        tag=f"Record_{n+1}"
        tags[n]="struct "+tag+" *"
        first=uses[0][2]
        layouts.append(("struct "+tag+" {",first))
        cursor=0
        for off,size in fields:
            if cursor<off:layouts.append((f"    uint8_t pad_{cursor:x}[{off-cursor}];",first))
            idx=next(i for pos,_,i,*_ in uses if pos==off)
            layouts.append((f"    uint{size*8}_t field_{off:x};",idx))
            cursor=off+size
        layouts.append(("};",first))
        for off,_,i,reg,load in uses:
            member=f"arg{n+1}->field_{off:x}"
            clause=f"{reg} = {member};" if load else f"{member} = {reg};"
            changes[i]=(changes.get(i,"")+" "+clause).strip()
    return layouts,changes,tags


def render(rows,arch,name,image=None):
    if not rows:return Source("",(),())
    rows=arm_patterns.normalize(rows)
    wide=arch=="ARM64"
    def regnum(reg):
        m=re.fullmatch(r"[wx]([0-7])" if wide else r"r([0-3])",reg)
        return int(m[1]) if m else None
    positions={r.va:i for i,r in enumerate(rows)}
    edges={i:positions[r.target] for i,r in enumerate(rows) if r.flow in ("branch","jump") and r.target in positions}
    targets=defaultdict(list)
    for i,dest in edges.items():targets[dest].append(i)
    conditions={}
    for i,dest in edges.items():
        m=re.fullmatch(r"if \((.+)\) goto loc_[0-9A-F]+;",rows[i].pseudo)
        if m:conditions[i]=m[1]
    headers=arm_patterns.headers(rows,edges,targets,conditions)
    consumed={idx for pair in headers.values() for idx in pair}
    loops={}
    for i,dest in edges.items():
        if dest<i and i in conditions and len(targets[dest])==1:
            if all(r.flow in ("fallthrough","call") and k not in targets for k,r in enumerate(rows[dest+1:i],dest+1)) and rows[dest].flow=="fallthrough":
                loops[dest]=i
    regions={}
    for i,j in edges.items():
        if i in consumed or i not in conditions or j<=i+1 or targets[j]!=[i]:continue
        middle=j-1
        end=edges.get(middle)
        if rows[middle].flow!="jump" or not end or end<=j or targets[end]!=[middle]:continue
        if any(k in targets and k!=j and k not in loops for k in range(i+1,end)):continue
        if any(rows[k].flow in ("branch","jump","return","stop") and k!=middle and k not in loops.values() for k in range(i+1,end)):continue
        regions[i]=(middle,end)
    used=consumed|set(loops.values())|set(regions)|{j for j,_ in regions.values()}
    singles={}
    for i,j in edges.items():
        if i in used or i not in conditions or j<=i+1 or targets[j]!=[i]:continue
        if all(k not in targets and rows[k].flow in ("fallthrough","call","return") for k in range(i+1,j)):
            singles[i]=j
    used.update(singles)
    labels={d for i,d in edges.items() if i not in used}
    inputs={}
    killed=set()
    facts=[]
    evidence=[]
    ret=None
    for i,row in enumerate(rows):
        for kind,regs in (("Read",row.reads),("Write",row.writes)):
            if regs:facts.append((i,kind,", ".join(regs),row.text))
        for reg in row.reads:
            n=regnum(reg)
            if n is not None and n not in killed and n not in inputs:
                inputs[n]=reg
                evidence.append((i,f"arg{n+1}","uint64_t" if reg.startswith("x") else "uint32_t",f"Incoming {reg} read before a local write"))
        if row.flow=="call":
            killed.update(range(8))
            ret=None
        for reg in row.writes:
            n=regnum(reg)
            if n is not None:
                killed.add(n)
                if n==0:ret=reg
    if sum(r.flow=="return" for r in rows)!=1 or rows[-1].flow!="return":ret=None
    if ret and edges:
        last=max(i for i,r in enumerate(rows) if ret in r.writes)
        if any(i<last<j or j<=last<=i for i,j in edges.items()):ret=None
    if ret and any(r.flow=="jump" and i not in edges for i,r in enumerate(rows)):ret=None
    layouts,changes,tags=records(rows,inputs,wide)
    frame,locals_=arm_patterns.frame(rows)
    changes.update(frame)
    arm_patterns.predicates(rows,conditions,targets,edges,changes,used)
    evidence=[(i,key,tags[int(key[3:])-1],note+" · constant-offset access")
              if int(key[3:])-1 in tags else (i,key,typ,note) for i,key,typ,note in evidence]
    args=[]
    for n in range(max(inputs,default=-1)+1):
        reg=inputs.get(n,"")
        typ="uint64_t" if reg.startswith("x") else "uint32_t" if reg else "unknown_t"
        args.append(f"{tags.get(n,typ)} arg{n+1}")
    kind="unknown_t" if not ret else "uint64_t" if ret.startswith("x") else "uint32_t"
    edits=getattr(image,"prototype_edits",{})
    edit=edits.get(rows[0].va)
    origin="inferred ABI"
    if edit:
        try:
            result,regs=abi_signature(edit,wide)
            if any(n>=len(regs) or reg[0]!=regs[n][0] for n,reg in inputs.items()):
                raise ValueError("Keep the width of observed incoming registers.")
            for n,tag in tags.items():
                if edit.args[n].rsplit(" ",1)[0].removeprefix("const ").replace(" ","")!=tag.replace(" ",""):
                    raise ValueError("Keep inferred record pointers. Use the shared type library to change fields.")
        except ValueError as exc:
            evidence.append((0,name,"Inactive prototype",str(exc)))
        else:
            args=list(edit.args) or ["void"]
            kind=edit.result
            ret=result
            origin="analyst prototype"
            evidence.append((0,name,kind,"Analyst prototype override"))
    header=f"{kind} {identifier(name)}({', '.join(args)})"
    lines=[f"/* {arch} · {origin} · register aliases retained */",header,"{"]
    lines[:0]=[line for line,_ in layouts]
    reverse=[idx for _,idx in layouts]+[0,0,0]
    mapping=[0]*len(rows)
    def emit(code,i,level):
        lines.append("    "*level+code)
        reverse.append(i)
    for var,bits in locals_.items():
        emit(f"uint{bits}_t {var};",0,1)
        evidence.append((next(k for k,v in frame.items() if re.search(r"\b"+var+r"\b",v)),var,
                         f"uint{bits}_t","Fixed offset in leaf stack frame"))
    if inputs:
        emit("; ".join(f"{r} = arg{n+1}" for n,r in sorted(inputs.items()))+";",0,1)
    def direct_call(r):
        dest=identifier(r.reference or f"sub_{r.target:X}")
        override=edits.get(r.target)
        if override:
            try:result,regs=abi_signature(override,wide)
            except ValueError:pass
            else:
                prefix=f"{result} = " if result else ""
                evidence.append((positions[r.va],dest,override.result,"Analyst prototype · direct call"))
                return f"{prefix}{dest}({', '.join(regs)});"
        profile=getattr(image,"local_profiles",{}).get(r.target)
        if profile and len(profile.rows)<=32 and profile.rows[-1].flow=="return" and all(
                item.flow=="fallthrough" for item in profile.rows[:-1]):
            written=set()
            reads={}
            out=None
            for item in profile.rows:
                for reg in item.reads:
                    n=regnum(reg)
                    if n is not None and n not in written:reads.setdefault(n,reg)
                for reg in item.writes:
                    n=regnum(reg)
                    if n is not None:
                        written.add(n)
                        if n==0:out=reg
            if out and set(reads)==set(range(len(reads))):
                args=", ".join(reads[k] for k in sorted(reads))
                return f"{out} = {dest}({args});"
        return f"{dest}(/* ABI registers */);"
    def statement(i,depth):
        r=rows[i]
        mapping[i]=len(lines)
        raw=changes.get(i,r.pseudo)
        if r.flow=="return" and (ret or kind=="void"):
            if raw!="return;":emit(raw,i,depth)
            raw=f"return {ret};" if ret else "return;"
        if r.flow=="call" and r.target is not None:
            raw=direct_call(r)
        if raw:emit(raw,i,depth)
    def block(start,stop,depth):
        i=start
        while i<stop:
            if i in labels:emit(f"loc_{rows[i].va:X}:",i,depth-1)
            if i in headers and headers[i][1]<stop:
                test,latch=headers[i]
                emit("while (1) {",i,depth)
                for k in range(i,test):statement(k,depth+1)
                mapping[test]=len(lines)
                emit(f"if ({conditions[test]}) break;",test,depth+1)
                for k in range(test+1,latch):statement(k,depth+1)
                mapping[latch]=len(lines)
                emit("}",latch,depth)
                i=latch+1
            elif i in regions and regions[i][1]<=stop and depth<16:
                middle,end=regions[i]
                mapping[i]=len(lines)
                condition=conditions[i]
                inverse=condition.replace(" == "," != ") if " == " in condition else f"!({condition})"
                emit(f"if ({inverse}) {{",i,depth)
                block(i+1,middle,depth+1)
                mapping[middle]=len(lines)
                emit("} else {",middle,depth)
                block(middle+1,end,depth+1)
                emit("}",end-1,depth)
                i=end
            elif i in singles and singles[i]<=stop:
                end=singles[i]
                mapping[i]=len(lines)
                emit(f"if (!({conditions[i]})) {{",i,depth)
                for k in range(i+1,end):statement(k,depth+1)
                emit("}",end-1,depth)
                i=end
            elif i in loops and loops[i]<stop:
                last=loops[i]
                emit("do {",i,depth)
                for k in range(i,last):statement(k,depth+1)
                mapping[last]=len(lines)
                emit("} while ("+conditions[last]+");",last,depth)
                i=last+1
            else:
                statement(i,depth)
                i+=1
    block(0,len(rows),1)
    emit("}",len(rows)-1,0)
    return Source("\n".join(lines),tuple(reverse),tuple(mapping),tuple(evidence),tuple(facts))

