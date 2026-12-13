"""Recover single-entry scalar regions. Reject any unconsumed jump."""
from dataclasses import replace
import re
from . import arm_patterns,scalars

VALUE=r"(?:arg\d+|local_[\da-f]+|v_\w+|result|[wr]\d+|0x[\da-f]+|\d+)"
COMPARE=re.compile(f"({VALUE}) (==|!=|>=|<=|>|<) ({VALUE})")
COPY=re.compile(r"(result|v_\w+|[wr]\d+) = (local_[\da-f]+|arg\d+);")
ASSIGN=re.compile(r"("+scalars.VAR+r") = (.+);")


class Unsupported(Exception):
    pass


def require(test):
    if not test:raise Unsupported


def translate(rows,decoder,src):
    """Emit only 32-bit register and fixed stack operations with known effects."""
    positions={r.va:i for i,r in enumerate(rows)}
    targets={i:positions.get(r.target) for i,r in enumerate(rows) if r.flow in ("branch","jump")}
    require(None not in targets.values())
    entered=set(targets.values())
    code={}
    tests={}
    kills={}
    if decoder is None:
        frame,slots=arm_patterns.frame(rows)
        require(slots and set(slots.values())=={32})
    for i,r in enumerate(rows):
        if r.flow=="jump":continue
        if r.flow=="branch":
            require(i and i not in entered and rows[i-1].flow=="fallthrough")
            prev=rows[i-1]
            if decoder:
                expr,ids=decoder.condition(i)
                require(ids==(i-1,i) and prev.mnemonic in ("cmp","test"))
                expr=expr.replace("(uint32_t)","")
            else:
                cc=r.mnemonic.removeprefix("b.").removeprefix("b")
                require(cc in arm_patterns.OPS and cc not in arm_patterns.SIGNED)
                if prev.mnemonic=="subs":
                    dst,_,rest=prev.operands.partition(", ")
                    require(re.fullmatch(r"[wr]\d+",dst))
                    kills[i]={dst}
                    prev=replace(prev,mnemonic="cmp",operands=rest)
                expr=arm_patterns.comparison(prev,cc)
            require(expr and COMPARE.fullmatch(expr))
            tests[i]=expr
            continue
        if i+1<len(rows) and rows[i+1].flow=="branch":continue
        if r.flow=="return":
            require(i==len(rows)-1)
            code[i]="return "+("result" if decoder else "w0" if src.text.startswith("/* ARM64") else "r0")+";"
            continue
        require(r.flow=="fallthrough")
        if decoder:
            require(r.mnemonic in ("push","pop","leave","mov","add","sub","xor","inc","dec","nop","and","or","imul"))
            text=decoder.statement(i)
            if not text:
                require(r.mnemonic in ("push","pop","leave","nop") or r.text in ("mov rbp, rsp","mov ebp, esp"))
            op=re.fullmatch(r"("+scalars.VAR+r") ([+*^|&-])= ("+VALUE+r");",text)
            if op:text=f"{op[1]} = {op[1]} {op[2]} {op[3]};"
            if text.endswith(("++;","--;")):text=f"{text[:-3]} = {text[:-3]} {text[-2]} 1;"
        else:
            text=frame.get(i,arm_patterns.arithmetic(r) or r.pseudo)
        if text:
            require(re.fullmatch(scalars.VAR+" = "+VALUE+r"(?: [*+^|&-] "+VALUE+r")?;",text))
            code[i]=text
    require(len(tests)>=2 and rows[-1].flow=="return")
    # Prove folded scratch registers dead on both successors of each test.
    original=code.copy()
    def dead(start,reg):
        seen=set()
        todo=[start]
        while todo:
            k=todo.pop()
            if k in seen:continue
            seen.add(k)
            if k>=len(rows):return False
            text=original.get(k,tests.get(k,""))
            m=ASSIGN.fullmatch(text)
            if reg in scalars.TOKEN.findall(m[2] if m else text):return False
            if (m and m[1]==reg) or reg in kills.get(k,()):continue
            if k in targets:todo.append(targets[k])
            if rows[k].flow not in ("jump","return"):todo.append(k+1)
        return True
    nodes={}
    for i,expr in tests.items():
        first=i-1
        for reg in kills.get(i,()):
            require(dead(i+1,reg) and dead(targets[i],reg))
        while first and first not in entered:
            m=COPY.fullmatch(code.get(first-1,""))
            if not m or m[1] not in scalars.TOKEN.findall(expr):break
            if not (dead(i+1,m[1]) and dead(targets[i],m[1])):break
            expr=scalars.TOKEN.sub(lambda v:m[2] if v[0]==m[1] else v[0],expr)
            first-=1
            del code[first]
        nodes[first]=("test",expr,targets[i],list(range(first,i+1)))
    for i,text in code.items():nodes[i]=("code",text,None,[i])
    for i,j in targets.items():
        if rows[i].flow=="jump" and j!=i+1:nodes[i]=("jump","",j,[i])
    remap={}
    for i in reversed(range(len(rows))):
        remap[i]=i if i in nodes else remap[i+1]
    ids={k:j for j,k in enumerate(sorted(nodes))}
    return [(kind,text,ids[remap[target]] if target is not None else None,idx)
            for _,(kind,text,target,idx) in sorted(nodes.items())]


def regions(nodes,body):
    def emit(depth,text,ids):
        body.append(("    "*depth,text,ids.copy()))
    def walk(lo,hi,depth):
        require(depth<=16)
        i=lo
        while i<hi:
            kind,expr,end,ids=nodes[i]
            if kind=="code":
                emit(depth,expr,ids)
                i+=1
                continue
            require(kind=="test" and i<end<=hi)
            cond=scalars.invert(expr)
            k=i+1
            # A common failure edge encodes AND. A branch over the second
            # guard to the true body encodes OR. Preserve evaluation order.
            while k<hi and nodes[k][0]=="test" and nodes[k][2]==end:
                cond+=" && "+scalars.invert(nodes[k][1])
                ids=ids+nodes[k][3]
                k+=1
            if k==i+1 and k<hi and end==k+1 and nodes[k][0]=="test" and end<nodes[k][2]<=hi:
                cond=expr+" || "+scalars.invert(nodes[k][1])
                ids=ids+nodes[k][3]
                end=nodes[k][2]
                k+=1
            require(k<end)
            tail=nodes[end-1]
            if tail[0]=="jump" and tail[2]==i:
                emit(depth,"while ("+cond+") {",ids)
                walk(k,end-1,depth+1)
                emit(depth,"}",tail[3])
            elif tail[0]=="jump" and end<tail[2]<=hi:
                emit(depth,"if ("+cond+") {",ids)
                walk(k,end-1,depth+1)
                emit(depth,"} else {",tail[3])
                walk(end,tail[2],depth+1)
                end=tail[2]
                emit(depth,"}",nodes[end-1][3])
            else:
                emit(depth,"if ("+cond+") {",ids)
                walk(k,end,depth+1)
                emit(depth,"}",nodes[end-1][3])
            i=end
    walk(0,len(nodes),1)


def recover(src,rows,decoder):
    if not 6<=len(rows)<=220 or src.unreached:return src
    if "goto " not in src.text and src.text.count("if (")<2:return src
    if decoder and (decoder.edit or decoder.switches or decoder.recovery.pointer):return src
    lines=src.text.splitlines()
    header=lines[0 if decoder else 1]
    if not re.fullmatch(r"uint32_t \w+\((?:uint32_t arg\d+(?:, uint32_t arg\d+)*)?\)",header):return src
    if any(k in src.text for k in ("uint64_t","asm(","switch (","->","jump_to(","[")):return src
    body=[]
    if not decoder:
        for i in range(header.count("uint32_t arg")):
            reg=("w" if src.text.startswith("/* ARM64") else "r")+str(i)
            body.append(("    ",f"{reg} = arg{i+1};",[0]))
    try:
        regions(translate(rows,decoder,src),body)
        result=scalars.simplify(body)
    except (Unsupported,ValueError,IndexError):
        return src
    # Carry machine indices through every merge, including collapsed predicates.
    identity=tuple(range(len(rows)))
    view=replace(src,row_to_line=identity,line_to_row=identity)
    return scalars.render(view,result,[header]+[""]*(len(rows)-1),0)

