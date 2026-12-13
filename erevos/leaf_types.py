"""Small typed leaf summaries supported by unambiguous register and load evidence."""
import re
from .recovery import base
from .arm_patterns import OPS,SIGNED


def summarize(rows,arch,abi=None):
    if not 2<=len(rows)<=5 or rows[-1].flow!="return":return None
    if any(r.flow!="fallthrough" for r in rows[:-1]):return None
    core=rows[:-1]
    if arch=="x64" and abi:
        if core[0].mnemonic=="endbr64":core=core[1:]
        if not core:return None
        last=core[-1]
        if len(core)==3 and core[0].text=="xor eax, eax" and last.operands=="al":
            op={"setg":">","setge":">=","setl":"<","setle":"<=","sete":"==","setne":"!="}.get(last.mnemonic)
            a,_,b=core[1].operands.partition(", ")
            if op and core[1].mnemonic=="test" and a==b and base(a)==abi[0] and a.startswith("e"):
                signed=op not in ("==","!=")
                return predicate(op,signed,len(rows)-2)
        if len(core)==1 and last.mnemonic in ("movsx","movzx","movsxd"):
            dst,_,reg=last.operands.partition(", ")
            if dst in ("eax","rax") and base(reg)==abi[0] and reg in ("cl","cx","ecx","dil","di","edi"):
                width=8 if reg in ("cl","dil") else 16 if reg in ("cx","di") else 32
                prefix="uint" if last.mnemonic=="movzx" else "int"
                kind=prefix+("32_t" if dst=="eax" else "64_t")
                arg=f"{prefix}{width}_t"
                return kind,arg+" arg1","arg1",((0,"arg1",arg,"Incoming low bits extended by "+last.mnemonic),
                                                 (0,"result",kind,"Extended integer return"))
        if len(core)>2 or last.mnemonic not in ("movsx","movzx","movsxd","mov"):return None
        m=re.fullmatch(r"(eax|rax), (byte|word|dword|qword) ptr \[(\w+)(?: \+ (\w+)(?:\*([1248]))?)?\]",last.operands)
        if not m or m[3]!=abi[0]:return None
        bits={"byte":8,"word":16,"dword":32,"qword":64}[m[2]]
        result=32 if m[1]=="eax" else 64
        signed=last.mnemonic.startswith("movs")
        idx=None
        if m[4]:
            if int(m[5] or 1)*8!=bits:return None
            if len(core)==1 and m[4]==abi[1]:
                idx="uint64_t"
            elif len(core)==2:
                dst,_,src=core[0].operands.partition(", ")
                if base(src)!=abi[1] or not src.startswith("e") or base(dst)!=m[4] or base(dst)==abi[0]:return None
                if core[0].mnemonic=="mov" and dst.startswith("e"):idx="uint32_t"
                elif core[0].mnemonic=="movsxd" and dst==m[4]:idx="int32_t"
                else:return None
            else:return None
        elif len(core)!=1:return None
    elif arch=="ARM64":
        if len(core)==2 and core[0].text=="cmp w0, #0":
            m=re.fullmatch(r"cset w0, (gt|ge|lt|le|eq|ne)",core[1].text)
            if m:return predicate(OPS[m[1]],m[1] in SIGNED,1)
        if len(core)!=1:return None
        m=re.fullmatch(r"(ldr(?:sb|sh|sw|b|h)?) ([wx])0, \[x0(?:, ([wx])1(?:, (uxtw|sxtw|lsl)(?: #([0-3]))?)?)?\]",core[0].text)
        if not m or not m[3]:return None  # preserve editable ARM records
        result=32 if m[2]=="w" else 64
        signed=m[1].startswith("ldrs")
        bits={"b":8,"h":16,"w":32}.get(m[1][-1],result)
        idx=None
        if m[3]:
            if (8<<int(m[5] or 0))!=bits:return None
            idx="uint64_t" if m[3]=="x" else "int32_t" if m[4]=="sxtw" else "uint32_t"
    else:return None
    prefix="int" if signed else "uint"
    kind=f"{prefix}{result}_t"
    pointer=f"const {prefix}{bits}_t *"
    params=pointer+"arg1"
    if idx:params+=", "+idx+" arg2"
    evidence=[(len(rows)-2,"arg1",pointer,f"Read-only leaf · {bits}-bit load")]
    if idx:evidence.append((0,"arg2",idx,f"Index scaled by {bits//8} bytes"))
    evidence.append((len(rows)-2,"result",kind,"Sign-extending load" if signed else "Integer load"))
    return kind,params,"arg1[arg2]" if idx else "*arg1",tuple(evidence)


def predicate(op,signed,site):
    kind="int32_t" if signed else "uint32_t"
    return "bool",kind+" arg1","arg1 "+op+" 0",((site-1,"arg1",kind,"Comparison against zero"),(site,"result","bool","Condition materialized as zero or one"))


def render(summary,src,rows,name):
    from .decompile import Source,identifier
    kind,params,expr,evidence=summary
    last=len(rows)-1
    text=f"{kind} {identifier(name)}({params})\n{{\n    return {expr};\n}}"
    return Source(text,(0,0,last-1,last),(2,)*len(rows),evidence,src.flow,src.unreached,src.links)

