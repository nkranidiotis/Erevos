"""Portable, declarative types. Bind an immutable dependency closure to a function."""
import re
from dataclasses import dataclass,field,replace
from .naming import allowed,TOKEN

EXAMPLE="""enum State uint32_t
Idle = 0
Running = 1

union Payload
uint32_t raw
int32_t signedValue

struct Header
0 State status

class Packet : Header
4 Payload payload.raw"""

SIZES={f"{sign}int{bits}_t":bits//8 for bits in (8,16,32,64) for sign in ("","u")}
HEADER=re.compile(r"(class|struct|union|enum) +(\w+)(?: +(?:: *)?(\w+))?")
NUMBER=r"-?(?:0x[0-9a-fA-F]{1,16}|[0-9]{1,20})"
CASE=re.compile(r"(\s*case +)("+NUMBER+r")(?=:)")
ARG=re.compile(r"\b(u?int(?:8|16|32|64)_t) +(arg\d+)\b")


def identifier(s):
    if (not allowed(s) or TOKEN.fullmatch(s) or s.startswith(("field_","pad_","Record_","Overlay_","Child_"))
        or s in SIZES or s in "class public private protected new delete template this namespace virtual using bool true false operator try catch throw typename constexpr friend nullptr".split()):
        raise ValueError(f"Invalid or reserved name {s[:80]}")


@dataclass
class Type:
    kind:str
    name:str
    raw:str
    size:int=0
    alignment:int=1
    fields:dict=field(default_factory=dict)
    values:dict=field(default_factory=dict)
    deps:list=field(default_factory=list)
    lines:list=field(default_factory=list)
    offsets:dict=field(default_factory=dict)

    def dependencies(self):
        ordered={}
        def add(t):
            if t.name not in ordered:
                for dep in t.deps:add(dep)
                ordered[t.name]=t
        add(self)
        return list(ordered.values())

    def snapshot(self,target):
        return target+" "+self.name+"\n"+"\n".join(t.raw for t in self.dependencies())

    def code(self):
        return "\n".join(line for t in self.dependencies() for line in t.lines)


def parse(text):
    if not isinstance(text,str) or len(text)>32768 or not text.isascii():
        raise ValueError("Use ASCII definitions up to 32 KiB.")
    blocks=[]
    for n,line in enumerate(text.splitlines(),1):
        line=" ".join(line.split())
        if not line:continue
        if HEADER.fullmatch(line):blocks.append([])
        if not blocks or len(blocks)>64 or len(blocks[-1])>=129:
            raise ValueError(f"Line {n} · supply a type header, max 64 types and 128 members each.")
        blocks[-1].append(line)
    types={}
    for block in blocks:
        kind,name,parent=HEADER.fullmatch(block[0]).groups()
        identifier(name)
        if name in types or len(block)<2:raise ValueError(f"{name} · duplicate or empty type.")
        t=Type(kind,name,"\n".join(block))
        title=kind+" "+name
        if kind=="enum":
            if parent not in SIZES:raise ValueError("Use enum Name uint32_t or another fixed-width integer.")
            title+=" : "+parent
            t.size=t.alignment=SIZES[parent]
        elif parent:
            base=types.get(parent)
            if kind!="class" or not base or base.kind not in ("class","struct") or ":" not in block[0]:
                raise ValueError("Use class Name : EarlierRecord for inheritance.")
            t.deps.append(base)
            t.fields.update(base.fields)
            t.size,t.alignment=base.size,base.alignment
            title+=" : public "+parent
        t.lines=[title+" {"]
        if kind=="class":t.lines.append("public:")
        names={v[1] for v in t.fields.values()}
        for s in block[1:]:
            if kind=="enum":
                m=re.fullmatch(r"(\w+) *= *("+NUMBER+")",s)
                if not m:raise ValueError("Use Name = value.")
                key=m[1]
                v=int(m[2],0)
                limit=1<<(8*t.size-(not parent.startswith("u")))
                if v in t.values or not (0 if parent.startswith("u") else -limit)<=v<limit:
                    raise ValueError("Duplicate or out-of-range enum value.")
                t.values[v]=key
                t.lines.append(f"    {key} = {v},")
            else:
                union=kind=="union"
                m=re.fullmatch((r"()" if union else r"(0x[0-9a-fA-F]{1,4}|\d{1,5}) ")+r"(\w+) (\w+)(?:\.(\w+))?",s)
                if not m:raise ValueError(f"{name} · expected "+("type member" if union else "offset type field"))
                off,typ,key,view=m.groups()
                off=int(off or "0",0)
                dep=types.get(typ)
                width=SIZES.get(typ)
                if dep and not union and dep.kind in ("enum","union"):
                    t.deps.append(dep)
                    width=dep.size
                if not width:raise ValueError("Use fixed-width integers or earlier enums and unions in records.")
                if dep and dep.kind=="union":
                    if view not in dep.fields:raise ValueError(f"Select a member, e.g. {key}.{next(iter(dep.fields))}")
                elif view:raise ValueError("Only union fields have member views.")
                if off%width or (not union and off<t.size) or off+width>65536:
                    raise ValueError(f"{key} · alignment, overlap or size error.")
                if not union and off>t.size:t.lines.append(f"    uint8_t pad_{t.size:x}[{off-t.size}];")
                t.offsets[len(t.lines)]=off
                t.lines.append(f"    {typ} {key};")
                t.fields[key if union else off]=(typ,key,width,view)
                t.size=max(t.size,off+width)
                t.alignment=max(t.alignment,width)
            identifier(key)
            if key in names or key==name or key in types:raise ValueError(f"Conflicting member {key}")
            names.add(key)
        t.lines.append("};")
        t.size=(t.size+t.alignment-1)//t.alignment*t.alignment
        types[name]=t
    if not types:raise ValueError("Enter at least one type.")
    return types


def unpack(value):
    if not isinstance(value,str) or len(value)>34000:raise ValueError("Invalid snapshot.")
    head,_,text=value.partition("\n")
    m=re.fullmatch(r"((?:(?:Record_|Overlay_|arg)[1-9]\d{0,2}|result|v_\w{1,32})) (\w+)",head)
    types=parse(text)
    if not m or m[2] not in types:raise ValueError("Unknown binding.")
    return m[1],types[m[2]]


def cases(lines,expr):
    level=None
    for i,line in enumerate(lines):
        if line.strip()==f"switch ({expr}) {{":level=0
        if level is None:continue
        if level==1 and (m:=CASE.match(line)):yield i,m
        level+=line.count("{")-line.count("}")
        if level<=0:level=None


def switches(source):
    selectors=re.findall(r"^\s*switch \((result|v_\w{1,32})\) \{",source.text,re.M)
    found={}
    for m in re.finditer(r"^    (u?int(?:8|16|32|64)_t) ([\w, ]+);$",source.text,re.M):
        for key in m[2].split(", "):
            if key in selectors:found[key]=m[1]
    return found


def infer(source,target):
    lines=source.text.splitlines()
    if target.startswith("Overlay_"):
        start=lines.index("union "+target+" {")
        members=lines[start+1:lines.index("};",start)]
        return "\n".join(["union Views"+target[8:],*(line.strip(" ;") for line in members)])
    if target.startswith("Record_"):
        from .layouts import fields
        rows=[f"{int(k.split('_')[-1],16)} {typ} member_{k.split('_')[-1]}" for k,typ,_ in fields(source) if k.startswith(target+".")]
        if rows:return "\n".join(["struct Recovered"+target[7:],*rows])
    else:
        typ=next((m[1] for m in ARG.finditer(source.text) if m[2]==target),None) or switches(source).get(target)
        nums=sorted({int(m[2],0) for _,m in cases(lines,target)})
        if nums and typ:
            suffix=target[3:] if target.startswith("arg") else "_"+target
            return "\n".join([f"enum Choice{suffix} {typ}",*(f"Value_{str(n).replace('-','neg_')} = {n}" for n in nums)])
    raise ValueError("Choose a record or a scalar argument used directly in a numeric switch.")


def apply(source,value):
    target,t=unpack(value)
    lines=source.text.split("\n")
    types={dep.name:dep for dep in t.dependencies()}
    start=stop=0
    links={}
    enums={}
    if t.kind=="enum" and target in switches(source):
        if SIZES[switches(source)[target]]!=t.size:raise ValueError("Choose an enum matching the selector width.")
        expr=f"({t.name}){target}"
        lines=[line.replace(f"switch ({target})",f"switch ({expr})") if line.strip()==f"switch ({target}) {{" else line for line in lines]
        enums[expr]=t
    elif t.kind=="enum":
        match=next((m for m in ARG.finditer(source.text) if m[2]==target),None)
        if not match or SIZES[match[1]]!=t.size:raise ValueError("Select an integer argument of matching width.")
        lines=(source.text[:match.start()]+t.name+" "+target+source.text[match.end():]).split("\n")
        enums[target]=t
    elif t.kind=="union":
        try:
            start=lines.index("union "+target+" {")
            stop=lines.index("};",start)+1
        except ValueError:raise ValueError("Select an Overlay target or use a union member in a record.") from None
        aliases={}
        for i in range(start+1,stop-1):
            m=re.fullmatch(r"    (\w+) (as_\d+);",lines[i])
            if not m or m[1] not in SIZES:raise ValueError("Unsupported union member.")
            choices=[key for typ,key,_,_ in t.fields.values() if typ==m[1]]
            if len(choices)!=1:raise ValueError(f"Supply exactly one {m[1]} view.")
            aliases[m[2]]=choices[0]
            links[choices[0]]=source.line_to_row[i]
        arg="arg"+target[8:]+"->"
        body=re.sub(r"\bunion "+target+r"\b",t.name,source.text)
        lines=re.sub(r"\b"+arg+r"(as_\d+)\b",lambda m:arg+aliases.get(m[1],m[1]),body).split("\n")
    else:
        try:
            start=lines.index("struct "+target+" {")
            stop=lines.index("};",start)+1
        except ValueError:raise ValueError("Select a recovered record. Use unions inside a struct or class.") from None

        arg="arg"+target[7:]+"->"
        aliases={}
        for i in range(start+1,stop-1):
            if re.fullmatch(r"    uint8_t pad_[\da-f]+\[\d+\];",lines[i]):continue
            m=re.fullmatch(r"    u?int(8|16|32|64)_t (field_([\da-f]+));",lines[i])
            if not m:raise ValueError("Nested pointers and arrays require the inferred layout.")
            off=int(m[3],16)
            if off not in t.fields:raise ValueError(f"Missing field at {off:#x}.")
            typ,key,width,view=t.fields[off]
            if view:width=types[typ].fields[view][2]
            if width*8!=int(m[1]):raise ValueError(f"Keep {m[1]} bits at {off:#x}.")
            aliases[m[2]]=key+("."+view if view else "")
            links[off]=source.line_to_row[i]
            if typ in types and types[typ].kind=="enum":enums[arg+key]=types[typ]
        body=re.sub(r"\bstruct "+target+r"\b",t.name,source.text)
        lines=re.sub(r"\b"+arg+r"(field_[\da-f]+)\b",lambda m:arg+aliases.get(m[1],m[1]),body).split("\n")
    for expr,enum in enums.items():
        for i,m in cases(lines,expr):
            key=enum.values.get(int(m[2],0))
            if key:lines[i]=m[1]+enum.name+"::"+key+lines[i][m.end():]
    anchor=source.line_to_row[start]
    reverse=[]
    for dep in types.values():
        for i in range(len(dep.lines)):
            off=dep.offsets.get(i) if dep.kind in ("class","struct") else None
            if t.kind=="union" and i in dep.offsets:off=dep.lines[i].split()[-1].rstrip(";")
            reverse.append(links.get(off,anchor))
    lines[start:stop]=t.code().splitlines()
    shift=len(reverse)-(stop-start)
    def remap(i):
        if start<=i<stop:
            row=source.line_to_row[i]
            return start+(reverse.index(row) if row in reverse else 0)
        return i+shift if i>=stop else i
    return replace(source,text="\n".join(lines),
                   line_to_row=source.line_to_row[:start]+tuple(reverse)+source.line_to_row[stop:],
                   row_to_line=tuple(map(remap,source.row_to_line)),
                   evidence=source.evidence+((anchor,target,t.kind+" "+t.name,"Analyst · shared type snapshot"),))

