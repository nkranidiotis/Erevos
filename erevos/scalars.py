"""Simplify closed, structured uint32 leaf functions. Reject other grammars."""
from dataclasses import replace
import re

VAR=r"(?:arg\d+|result|local_[\da-f]+|v_\w+|[wr]\d+)"
TOKEN=re.compile(r"\b"+VAR+r"\b")
ASSIGN=re.compile(r"("+VAR+r") = (.+);")
INVERSE={"<":">=","<=":">",">":"<=",">=":"<","==":"!=","!=":"=="}


def invert(expr):
    m=re.fullmatch(r"(\w+) (<=|>=|==|!=|<|>) (\w+)",expr)
    return f"{m[1]} {INVERSE[m[2]]} {m[3]}" if m else f"!({expr})"


def graph(body):
    """Build edges over structured statements, including both loop exits."""
    edges=[{i+1} for i in range(len(body))]
    stack=[]
    for i,(_,s,_) in enumerate(body):
        if s=="do {" or s.startswith(("if (","while (")) and s.endswith(" {"):
            stack.append(i)
        elif s=="} else {":
            start=stack.pop()
            if not body[start][1].startswith("if ("):raise ValueError
            edges[start].add(i+1)
            stack.append(i)
        elif s=="}":
            start=stack.pop()
            head=body[start][1]
            if head=="do {":raise ValueError
            if head.startswith("while ("):edges[i]={start}
            if head=="} else {":edges[start]={i+1}
            else:edges[start].add(i+1)
        elif s.startswith("} while ("):
            start=stack.pop()
            if body[start][1]!="do {":raise ValueError
            edges[i].add(start+1)
        elif s.endswith(") break;"):
            if not body[stack[-1]][1].startswith("while ("):raise ValueError
            edges[i].update(edges[stack[-1]])
        elif s.startswith("return "):edges[i]=set()
    if stack:raise ValueError
    for i,(_,s,_) in enumerate(body):
        if s.endswith(") break;"):
            if not body[i-1][1]=="while (1) {":raise ValueError
            edges[i]=edges[i-1].copy()
            edges[i].discard(i)
            edges[i].add(i+1)
    return edges


def liveness(body):
    edges=graph(body)
    defs=[]
    reads=[]
    for _,s,_ in body:
        m=ASSIGN.fullmatch(s)
        defs.append({m[1]} if m else set())
        reads.append(set(TOKEN.findall(m[2] if m else s)))
    live=[set() for _ in range(len(body)+1)]
    for _ in range(32):
        changed=False
        for i in reversed(range(len(body))):
            out=set().union(*(live[k] for k in edges[i]))
            new=reads[i]|(out-defs[i])
            if new!=live[i]:
                changed=True
                live[i]=new
        if not changed:
            return [set().union(*(live[j] for j in group)) for group in edges]
    raise ValueError


def fold(body):
    # A load immediately after the loop header may feed only its exit test.
    for i in range(len(body)-2):
        if body[i][1]!="while (1) {":continue
        load=ASSIGN.fullmatch(body[i+1][1])
        test=re.fullmatch(r"if \((.+)\) break;",body[i+2][1])
        if not (load and test and TOKEN.fullmatch(load[2])):raise ValueError
        if load[1]==load[2] or load[1] not in TOKEN.findall(test[1]):raise ValueError
        trial=body[:i+1]+body[i+2:]
        if load[1] in liveness(trial)[i+1]:raise ValueError
        expr=TOKEN.sub(lambda m:load[2] if m[0]==load[1] else m[0],test[1])
        body[i:i+3]=[(body[i][0],"while ("+invert(expr)+") {",sum((b[2] for b in body[i:i+3]),[]))]
        return True
    return False


def copies(body):
    """Must-copy dataflow. A join keeps only facts shared by all predecessors."""
    from collections import deque
    if not body:return
    edges=graph(body)
    states={0:{}}
    work=deque([0])
    fuel=len(body)*32
    while work:
        fuel-=1
        if fuel<0:return
        i=work.popleft()
        before=states[i]
        m=ASSIGN.fullmatch(body[i][1])
        after=before
        if m:
            lhs,rhs=m.groups()
            value=before.get(rhs,rhs)
            after={k:v for k,v in before.items() if k!=lhs and v!=lhs}
            if TOKEN.fullmatch(value) and value!=lhs:
                after[lhs]=value
        for dest in edges[i]:
            if dest>=len(body):continue
            if dest in states:
                old=states[dest]
                shared={k:v for k,v in old.items() if after.get(k)==v}
                if shared==old:continue
                states[dest]=shared
            else:
                states[dest]=after
            work.append(dest)
    for i,known in states.items():
        indent,s,ids=body[i]
        m=ASSIGN.fullmatch(s)
        value=TOKEN.sub(lambda x:known.get(x[0],x[0]),m[2] if m else s)
        body[i]=(indent,f"{m[1]} = {value};" if m else value,ids)


def simplify(body):
    while fold(body):pass
    copies(body)
    for _ in range(5):
        live=liveness(body)
        for i,(indent,s,ids) in enumerate(body):
            m=ASSIGN.fullmatch(s)
            if not m:continue
            lhs,rhs=m.groups()
            if lhs not in live[i] or lhs==rhs:
                body[i]=(indent,"",ids)
                continue
            if i+1==len(body) or lhs in live[i+1]:continue
            d,t,more=body[i+1]
            n=ASSIGN.fullmatch(t)
            expr=n[2] if n else t
            if d!=indent or not (n or t.startswith(("if (","return "))):continue
            uses=TOKEN.findall(expr).count(lhs)
            if not uses or (uses>1 and not TOKEN.fullmatch(rhs)):continue
            if (not TOKEN.fullmatch(rhs) and rhs.count("(")+expr.count("(")>=2) or len(rhs)>46 or "?" in rhs:continue
            if re.fullmatch(r"0x[\da-f]+|\d+",rhs) and expr!=lhs and not t.startswith("return "):
                # Preserve the unsigned width of constants moved out of a register.
                rhs+="u"
            # Preserve the intermediate width before shifts and arithmetic.
            if not TOKEN.fullmatch(rhs) and not re.fullmatch(r"(?:0x[\da-f]+|\d+)u?",rhs):
                if expr!=lhs and t!="return "+lhs+";":rhs=f"({rhs})"
            value=TOKEN.sub(lambda x:rhs if x[0]==lhs else x[0],expr)
            body[i+1]=(d,f"{n[1]} = {value};" if n else value,ids+more)
            body[i]=(indent,"",[])
        compact=[]
        skipped=[]
        for d,t,ids in body:
            if not t:skipped+=ids
            else:
                compact.append((d,t,skipped+ids))
                skipped=[]
        if len(compact)==len(body):break
        body=compact
    # Remove empty side-effect-free guards, retaining their navigation indices.
    for i in reversed(range(len(body)-2)):
        if i+2<len(body) and body[i][1].startswith("if (") and body[i][1].endswith(" {") and body[i+1][1]=="}":
            body[i+2][2][:0]=body[i][2]+body[i+1][2]
            del body[i:i+2]
    if len(body)>1:
        m=ASSIGN.fullmatch(body[-2][1])
        if m and body[-1][1]=="return "+m[1]+";" and "?" in m[2]:
            body[-2]=(body[-2][0],"return "+m[2]+";",body[-2][2]+body[-1][2])
            body.pop()
            copies(body)
            live=liveness(body)
            for i in reversed(range(len(body)-1)):
                m=ASSIGN.fullmatch(body[i][1])
                if m and m[1] not in live[i]:
                    body[i+1][2][:0]=body[i][2]
                    body.pop(i)
    if len(body)>=6 and body[-6][1].startswith("if (") and body[-4][1]=="} else {" and body[-2][1]=="}":
        a,b=(ASSIGN.fullmatch(body[j][1]) for j in (-5,-3))
        if a and b and a[1]==b[1] and body[-1][1]=="return "+a[1]+";":
            for j,m in ((-5,a),(-3,b)):
                d,_,ids=body[j]
                body[j]=(d,"return "+m[2]+";",ids)
            body[-2][2].extend(body[-1][2])
            body.pop()
    return body


def clean(src,rows):
    if not 4<=len(rows)<=220 or src.unreached:return src
    if not (any(k in src.text for k in ("while ("," ? ")) or
            ("if (" in src.text and "local_" in src.text and len(rows)>=10)):return src
    if any(r.flow in ("call","stop") for r in rows):return src
    if any(k in src.text for k in ("asm(","goto ","->","flags","[","*(","unknown_t","uint64_t","struct ","switch ")):return src
    lines=src.text.splitlines()
    start=1 if lines[0].startswith("/* ARM") else 0
    if not re.fullmatch(r"uint32_t \w+\((?:uint32_t arg\d+(?:, uint32_t arg\d+)*)?\)",lines[start]):return src
    if lines[start+1]!="{" or lines[-1]!="}":return src
    body=[]
    stack=[]
    for n,line in enumerate(lines[start+2:-1],start+2):
        text=line.strip()
        if not text or text.startswith("uint32_t "):continue
        if re.fullmatch(r"esp [-+]= (?:0x[\da-f]+|\d+);",text):
            stack.append(text)
            continue
        indent=line[:len(line)-len(line.lstrip())]
        for s in text.replace("(uint32_t)","").split("; "):
            if not s.endswith((";","{","}")):s+=";"
            op=re.fullmatch(r"("+VAR+r") (<<|>>|[+*^|&-])= (.+);",s)
            if op:s=f"{op[1]} = {op[1]} {op[2]} {op[3]};"
            if s.endswith(("++;","--;")):s=f"{s[:-3]} = {s[:-3]} {s[-2]} 1;"
            if not (ASSIGN.fullmatch(s) or s.startswith(("return ","while (","if (","} while (")) or s in ("}","do {","} else {")):return src
            if re.search(r"\b(?!if\b|while\b|return\b)\w+\s*\(",s) or re.search(r"[/%,\"']|\*\s*\(",s):return src
            if any(not (TOKEN.fullmatch(w) or w in ("do","if","else","while","break","return")) for w in re.findall(r"\b[a-zA-Z_]\w*",s)):return src
            if re.search(r"(?<![=<>!])=(?!=)",s) and not ASSIGN.fullmatch(s):return src
            body.append((indent,s,[n]))
    if stack and (len(stack)!=2 or not stack[0].startswith("esp -=") or stack[1]!=stack[0].replace("-=","+=")):return src
    if not body or not body[-1][1].startswith("return "):return src
    try:body=simplify(body)
    except (ValueError,IndexError):return src
    return render(src,body,lines,start)


def render(src,body,lines,start):
    names={}
    hints=list(src.evidence)
    used=set(TOKEN.findall(" ".join(t for _,t,_ in body)))
    reserved=used|set(re.findall(r"\w+",lines[start]))
    def bind(old,new,idx,why):
        if old in names or old.startswith("arg") or new in reserved:return
        names[old]=new
        reserved.add(new)
        hints.append((src.line_to_row[idx],new,"uint32_t",why+" · "+old))
    counters=[]
    for _,s,ids in body:
        if "while (" in s:
            for v in TOKEN.findall(s):
                if any(t==f"{v} = {v} + 1;" for _,t,_ in body):
                    if v not in counters:
                        key="v_index" if not counters else f"v_index_{len(counters)+1}"
                        bind(v,key,ids[-1],"Unit increment and loop condition")
                        counters.append(v)
    if "v_index" in names.values():
        idx=next(k for k,v in names.items() if v=="v_index")
        for _,s,ids in body:
            m=ASSIGN.fullmatch(s)
            if m and idx in TOKEN.findall(m[2]) and m[1] in TOKEN.findall(m[2]) and m[1] not in counters:
                bind(m[1],"v_accum",ids[-1],"Updated using previous value and loop index")
    for v in sorted(used):
        if re.fullmatch(r"[wr]\d+",v):bind(v,"v_"+v,body[0][2][0],"Register storage")
    out=[lines[start],"{"]
    reverse=[0,0]
    local=sorted(names.get(v,v) for v in used if not v.startswith("arg"))
    if local:
        out.append("    uint32_t "+", ".join(local)+";")
        reverse.append(0)
    positions={}
    for indent,t,ids in body:
        for i in ids:positions.setdefault(i,len(out))
        t=TOKEN.sub(lambda m:names.get(m[0],m[0]),t)
        m=re.fullmatch(r"if \(!\((\w+ (?:<=|>=|==|!=|<|>) \w+)\)\) \{",t)
        if m:t="if ("+invert(m[1])+") {"
        step=re.fullmatch(r"(\w+) = \1 \+ 1;",t)
        if step:t=step[1]+"++;"
        compound=re.fullmatch(r"(\w+) = \1 ([+^*-]) (\w+);",t)
        if compound:t=f"{compound[1]} {compound[2]}= {compound[3]};"
        out.append(indent+t)
        reverse.append(src.line_to_row[ids[-1]])
    out.append("}")
    reverse.append(len(src.row_to_line)-1)
    pos=len(out)-1
    for n in reversed(range(len(lines))):
        pos=positions.setdefault(n,pos)
    return replace(src,text="\n".join(out),line_to_row=tuple(reverse),
                   row_to_line=tuple(positions[n] for n in src.row_to_line),evidence=tuple(hints))

