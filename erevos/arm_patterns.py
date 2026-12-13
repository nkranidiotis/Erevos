"""Local ARM idioms with instruction indices preserved for navigation."""
from dataclasses import replace
import re

OPS={"eq":"==","ne":"!=","hs":">=","cs":">=","lo":"<","cc":"<","hi":">","ls":"<=",
     "lt":"<","gt":">","le":"<=","ge":">="}
SIGNED={"lt","gt","le","ge"}


def comparison(row,cc):
    if row.mnemonic.removesuffix(".w")!="cmp" or cc not in OPS:return None
    pair=re.fullmatch(r"([xwr]\d+), #?([xwr]\d+|0x[\da-f]+|\d+)",row.operands)
    if not pair:return None
    left,right=pair.groups()
    if cc in SIGNED:
        cast="(int64_t)" if left.startswith("x") else "(int32_t)"
        left,right=cast+left,cast+right
    return f"{left} {OPS[cc]} {right}"


def arithmetic(row):
    m=re.fullmatch(r"([rw]\d+), flags = (adds|subs|eors|movs|lsls)\(([^()]+)\);",row.pseudo)
    if not m:return None
    parts=m[3].split(", ")
    if not all(re.fullmatch(r"[wr]\d+|0x[\da-f]+|\d+",p) for p in parts):return None
    if m[2]=="movs" and len(parts)==1:return f"{m[1]} = {parts[0]};"
    if len(parts)!=2 or m[2]=="movs":return None
    if m[2]=="lsls" and (not parts[1].isdigit() or int(parts[1])>=32):return None
    op={"adds":"+","subs":"-","eors":"^","lsls":"<<"}[m[2]]
    return f"{m[1]} = {parts[0]} {op} {parts[1]};"


def select_test(rows,i,cc):
    prev=rows[i]
    test=comparison(prev,cc)
    if test:
        rows[i]=replace(prev,pseudo="")
        return test
    plain=arithmetic(prev)
    if plain and cc in ("eq","ne"):
        rows[i]=replace(prev,pseudo=plain)
        return f"{plain.split()[0]} {OPS[cc]} 0"


def flags_dead(rows,i):
    for nxt in rows[i+1:i+33]:
        if nxt.flow=="return":return True
        if nxt.flow!="fallthrough" or set(nxt.reads)&{"cpsr","nzcv","apsr"}:return False
        if nxt.mnemonic in ("cmp","subs","adds"):return True
    return False


def flag_condition(cc,nzcv):
    n,z,c,v=(bool(nzcv&bit) for bit in (8,4,2,1))
    return {"eq":z,"ne":not z,"cs":c,"hs":c,"cc":not c,"lo":not c,
            "hi":c and not z,"ls":not c or z,"lt":n!=v,"ge":n==v,
            "gt":not z and n==v,"le":z or n!=v}[cc]


def conditional_compare(rows,i,cc,entered):
    """CCMP uses literal NZCV on the skipped path. Fuse only stable operands."""
    prev=rows[i-1]
    if prev.mnemonic!="ccmp" or prev.va in entered or cc not in OPS:return None
    parts=prev.operands.split(", ")
    if len(parts)!=4 or parts[3] not in OPS or not re.fullmatch(r"#(?:0x[\da-f]+|\d+)",parts[2]):return None
    rhs=comparison(replace(prev,mnemonic="cmp",operands=", ".join(parts[:2])),cc)
    if not rhs:return None
    fallback=flag_condition(cc,int(parts[2][1:],0))
    opposite={"eq":"ne","ne":"eq","cs":"lo","cc":"hs","hs":"lo","lo":"hs","hi":"ls","ls":"hi",
              "ge":"lt","lt":"ge","le":"gt","gt":"le"}
    guard=opposite[parts[3]] if fallback else parts[3]
    changed=set()
    for j in range(i-2,max(-1,i-10),-1):
        row=rows[j]
        if row.mnemonic=="cmp":
            lhs=comparison(row,guard)
            if not lhs or changed.intersection(re.findall(r"\b[wx](\d+)",lhs)):return None
            rows[j]=replace(row,pseudo="")
            rows[i-1]=replace(prev,pseudo="")
            return f"{lhs} {'||' if fallback else '&&'} {rhs}"
        if row.va in entered or row.mnemonic not in ("add","sub","and","eor","orr","mov","nop"):return None
        changed.update(reg[1:] for reg in row.writes if reg.startswith(("w","x")))
    return None


def normalize(rows):
    # Replace an unconditional jump to its own fall-through, keeping its row.
    rows=list(rows)
    entered=set()
    for i,r in enumerate(rows):
        if r.flow=="jump" and i+1<len(rows) and r.target==rows[i+1].va:
            rows[i]=replace(r,flow="fallthrough",pseudo="",target=None)
        elif r.flow in ("jump","branch","call"):entered.add(r.target)
    for i,r in enumerate(rows):
        if not i or r.va in entered:continue
        prev=rows[i-1]
        if (r.mnemonic=="csel" or prev.mnemonic=="it") and not flags_dead(rows,i):continue
        if r.mnemonic=="csel":
            m=re.fullmatch(r"([wx]\d+), ([wx](?:\d+|zr)), ([wx](?:\d+|zr)), (\w+)",r.operands)
            if not m:continue
            dest,yes,no,cc=m.groups()
            yes,no=["0" if v.endswith("zr") else v for v in (yes,no)]
            test=conditional_compare(rows,i,cc,entered) or select_test(rows,i-1,cc)
            if test:
                rows[i]=replace(r,pseudo=f"{dest} = {test} ? {yes} : {no};")
        elif i>=2 and prev.mnemonic=="it" and prev.va not in entered and r.mnemonic=="mov"+prev.operands:
            m=re.fullmatch(r"(r\d+), #?(r\d+|0x[\da-f]+|\d+)",r.operands)
            test=select_test(rows,i-2,prev.operands) if m else None
            if m and test:
                rows[i-1]=replace(prev,pseudo="")
                rows[i]=replace(r,pseudo=f"{m[1]} = {test} ? {m[2]} : {m[1]};")
    return rows


def frame(rows):
    """Recognize non-escaping, naturally aligned slots of a single leaf frame."""
    if len(rows)<4 or rows[-1].flow!="return":return {},{}
    allocation=re.fullmatch(r"sub(?:\.w)? sp, (?:sp, )?#(0x[\da-f]+|\d+)",rows[0].text)
    if not allocation or rows[-2].text!=rows[0].text.replace("sub","add",1):return {},{}
    size=int(allocation[1],0)
    if size>65536:return {},{}
    slots={}
    code={}
    for i,r in enumerate(rows[1:-2],1):
        if r.flow in ("call","stop","return") or r.target==rows[0].va:return {},{}
        if "sp" not in r.operands:
            if "sp" in r.writes or "sp" in r.reads:return {},{}
            continue
        m=re.fullmatch(r"(ldr|str)(?:\.w)? ([xwr]\d+|[wx]zr), \[sp(?:, #(0x[\da-f]+|\d+))?\]",r.text)
        if not m:return {},{}
        op,reg,offset=m.groups()
        off=int(offset or "0",0)
        width=8 if reg.startswith("x") else 4
        if off%width or off+width>size or slots.setdefault(off,width)!=width:return {},{}
        var=f"local_{size-off:x}"
        if reg.endswith("zr"):
            if op!="str":return {},{}
            reg="0"
        code[i]=f"{reg} = {var};" if op=="ldr" else f"{var} = {reg};"
    if not slots or any(off+width>next_off for (off,width),next_off in zip(sorted(slots.items()),sorted(slots)[1:])):return {},{}
    code[0]=code[len(rows)-2]=""
    return code,{f"local_{size-off:x}":width*8 for off,width in slots.items()}


def headers(rows,edges,targets,conditions):
    # Single-entry, single-exit pre-test loops only.
    result={}
    for latch,start in edges.items():
        if start>=latch or rows[latch].flow!="jump" or targets[start]!=[latch]:continue
        end=latch+1
        if end>=len(rows) or len(targets.get(end,()))!=1:continue
        test=targets[end][0]
        if not start<=test<latch or test not in conditions:continue
        if any(k in targets or (k!=test and rows[k].flow!="fallthrough") for k in range(start+1,latch)):continue
        if latch in targets or (start!=test and rows[start].flow!="fallthrough"):continue
        result[start]=(test,latch)
    return result


def predicates(rows,conditions,targets,edges,changes,used):
    """Only substitute a predicate when its operands survive to the branch."""
    if any(r.flow in ("call","stop") or "asm(" in r.pseudo for r in rows):return
    if any(r.flow=="branch" and i not in used for i,r in enumerate(rows)):return
    if any(r.flow=="fallthrough" and set(r.reads)&{"nzcv","cpsr","apsr"} and
           not (r.mnemonic in ("it","csel") or r.mnemonic.startswith("mov")) for r in rows):return
    for i,cond in conditions.items():
        cc=cond.removeprefix("flags_")
        if cc not in OPS or i in targets:continue
        # Keep the original flags when a second branch may consume them.
        def reused(k):
            pending=[k]
            seen=set()
            while pending:
                k=pending.pop()
                if k in seen:continue
                if k>=len(rows) or len(seen)>=64:return True
                seen.add(k)
                nxt=rows[k]
                if nxt.mnemonic in ("cmp","adds","subs") or nxt.flow=="return":continue
                if nxt.flow=="jump" and k in edges:pending.append(edges[k])
                elif nxt.flow=="fallthrough":pending.append(k+1)
                elif nxt.mnemonic in ("cbz","cbnz","tbz","tbnz") and k in edges:
                    pending.extend((edges[k],k+1))
                else:return True
            return False
        if reused(i+1) or reused(edges[i]):continue
        for j in range(i-1,max(-1,i-5),-1):
            r=rows[j]
            if r.flow!="fallthrough":break
            test=comparison(r,cc)
            if r.mnemonic=="subs":
                # Only discard a subtraction result killed on both successors.
                m=re.fullmatch(r"(w\d+), (w\d+), #(0x[\da-f]+|\d+)",r.operands)
                if m and j==i-1:
                    def killed(k):
                        while k<len(rows) and not rows[k].pseudo and rows[k].flow=="fallthrough":k+=1
                        if k>=len(rows):return False
                        reg=m[1]
                        return reg in rows[k].writes and not {reg,"x"+reg[1:]}&set(rows[k].reads)
                    if killed(i+1) and killed(edges[i]):
                        test=comparison(replace(r,mnemonic="cmp",operands=f"{m[2]}, #{m[3]}"),cc)
            if test:
                def family(reg):return "x"+reg[1:] if reg.startswith("w") else reg
                operands=set(map(family,r.reads))
                if any(k in targets or set(map(family,rows[k].writes))&operands for k in range(j+1,i)):break
                conditions[i]=test
                changes[j]=""
                break
            if (j in targets or r.mnemonic not in ("add","sub","mov","eor","nop") or
                    set(r.writes)&{"nzcv","cpsr","apsr"}):break

    for i,r in enumerate(rows):
        value=arithmetic(r)
        if value and i not in changes:
            for j in range(i+1,min(len(rows),i+64)):
                nxt=rows[j]
                if nxt.mnemonic=="cmp" or arithmetic(nxt):
                    changes[i]=value
                    break
                if nxt.flow=="jump" and j in edges and edges[j]<i:
                    prefix=rows[edges[j]:i]
                    if any(p.mnemonic=="cmp" and all(q.flow=="fallthrough" and not set(q.reads)&{"nzcv","cpsr","apsr"}
                           for q in prefix[:n]) for n,p in enumerate(prefix[:5])):
                        changes[i]=value
                if nxt.flow!="fallthrough" or set(nxt.reads)&{"nzcv","cpsr","apsr"}:break
