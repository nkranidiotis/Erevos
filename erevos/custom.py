"""Parse a function-local analyst layout without evaluating C expressions."""
import re
from dataclasses import replace
from .naming import allowed


def parse(text):
    if not isinstance(text,str) or len(text)>8192:raise ValueError("Layout exceeds 8 KiB.")
    lines=[line.strip() for line in text.splitlines() if line.strip()]
    if not 2<=len(lines)<=129:raise ValueError("Supply a header and 1–128 fields.")
    header=re.fullmatch(r"(Record_[1-9]\d{0,2}|Custom) +(\w+)",lines[0])
    if not header or not allowed(header[2]) or header[2].startswith(("Record_","Child_")):
        raise ValueError("Start with Record_1 Point or Custom Point.")
    fields={}
    names=set()
    end=0
    for line in lines[1:]:
        m=re.fullmatch(r"(0x[\da-fA-F]{1,5}|\d{1,5}) +(u?int(8|16|32|64)_t|char) +(\w+)(?:\[(\d{1,5})\])?;?",line)
        if not m:raise ValueError("Use offset, integer type and field name, e.g. 0x10 char label[32]")
        offset=int(m[1],16 if m[1].startswith("0x") else 10)
        unit=int(m[3] or 8)//8
        count=int(m[5] or 1)
        if offset<end or offset%unit or not count or offset+unit*count>65536:
            raise ValueError("Use aligned, non-overlapping fields in ascending order, within 64 KiB.")
        if not allowed(m[4]) or m[4] in names or m[4].startswith(("pad_","field_")):
            raise ValueError("Use unique field names without reserved prefixes.")
        names.add(m[4])
        end=offset+unit*count
        fields[offset]=(m[2],m[4],end,m[5])
    return header[1],header[2],fields


def apply(source,text):
    tag,name,fields=parse(text)
    lines=source.text.split("\n")
    start=stop=0
    aliases={}
    links={}
    if tag!="Custom":
        try:
            start=lines.index("struct "+tag+" {")
            stop=lines.index("};",start)+1
        except ValueError:
            raise ValueError("Choose a record present in the current function.") from None
        for n in range(start+1,stop-1):
            if re.fullmatch(r"    uint8_t pad_[\da-f]+\[\d+\];",lines[n]):continue
            m=re.fullmatch(r"    u?int(8|16|32|64)_t field_([\da-f]+);",lines[n])
            if not m:raise ValueError("Nested pointers require the inferred layout.")
            off=int(m[2],16)
            if off not in fields or fields[off][3] or fields[off][2]-off!=int(m[1])//8:
                raise ValueError(f"Keep the original {m[1]}-bit scalar at {off:#x}.")
            aliases["field_"+m[2]]=fields[off][1]
            links[off]=source.line_to_row[n]
    block=[f"struct {name} {{"]
    reverse=[source.line_to_row[start]]
    end=0
    for off,(typ,field,after,count) in fields.items():
        if off>end:
            block.append(f"    uint8_t pad_{end:x}[{off-end}];")
            reverse.append(reverse[0])
        suffix=f"[{count}]" if count else ""
        block.append(f"    {typ} {field}{suffix};")
        reverse.append(links.get(off,reverse[0]))
        end=after
    block.append("};")
    reverse.append(reverse[0])
    body="\n".join(lines[:start]+block+lines[stop:])
    if aliases:
        body=re.sub(r"\bstruct "+tag+r"\b","struct "+name,body)
        body=re.sub(r"\b(arg"+tag[7:]+r"->)(field_[\da-f]+)\b",lambda m:m[1]+aliases.get(m[2],m[2]),body)
    shift=len(block)-(stop-start)
    return replace(source,text=body,line_to_row=source.line_to_row[:start]+tuple(reverse)+source.line_to_row[stop:],
                   row_to_line=tuple(n+shift if n>=stop else n for n in source.row_to_line),
                   evidence=source.evidence+((reverse[0],name,"struct "+name,"Analyst-defined layout · "+tag),))

