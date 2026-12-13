"""Conservative two-level loads and read-only MSVC class metadata."""
import re
import struct
from .recovery import base

SIZE = {"byte":1,"word":2,"dword":4,"qword":8}


def vtables(image):
    if image.arch!="x64":
        return ()
    found = []
    remaining = 4*1024*1024
    checks = 4096
    for section in image.sections:
        if section.executable or section.flags & 0x80000000 or not remaining:
            continue
        va = image.image_base + section.rva
        data = image.bytes_at(va,min(section.mapped_size,remaining))
        remaining -= len(data)
        for pos in range(0,len(data)-15,8):
            locator,first = struct.unpack_from("<QQ",data,pos)
            if not (image.image_base <= locator < image.image_base+image.image_size):
                continue
            if not (image.image_base <= first < image.image_base+image.image_size):
                continue
            checks -= 1
            if checks<0:
                return tuple(found)
            raw = image.bytes_at(locator,24)
            if len(raw)!=24:
                continue
            sig,delta,_,type_rva,hierarchy,self_rva = struct.unpack("<6I",raw)
            if sig!=1 or image.image_base+self_rva!=locator:
                continue
            desc = image.bytes_at(image.image_base+type_rva+16,256)
            match = re.match(rb"\.\?A[UV]([A-Za-z0-9_@$?]+?)@@\x00",desc)
            header = image.bytes_at(image.image_base+hierarchy,16)
            if not match or len(header)!=16 or not 1<=int.from_bytes(header[8:12],"little")<=4096:
                continue
            methods = []
            for slot in range(pos+8,min(len(data)-7,pos+8+8*128),8):
                addr = struct.unpack_from("<Q",data,slot)[0]
                sec = image.section_at(addr)
                if not sec or not sec.executable or image.offset(addr) is None:
                    break
                methods.append(addr)
            if methods:
                found.append((match[1].decode("ascii"),va+pos+8,tuple(methods),delta))
                if len(found)==128:
                    return tuple(found)
    return tuple(found)


def nested(dec):
    """Recognize pointer fields followed exclusively by aligned member loads."""
    rec = dec.recovery
    dec.indirect = {}
    dec.nested = {}
    for (i,mem), access in rec.accesses.items():
        row = dec.rows[i]
        reg,_,src = row.operands.partition(", ")
        if (row.mnemonic!="mov" or src!=mem or access.index or access.size!=dec.vars.bits//8
                or reg not in row.writes or access.arg not in rec.pointer or i in dec.incoming):
            continue
        if sum(a.offset==access.offset for a in rec.by_arg[access.arg])!=1:
            continue
        hits = []
        pattern = re.compile(r"(byte|word|dword|qword) ptr \["+reg+r"(?: \+ (0x[\da-f]+|\d+))?\]")
        for j in range(i+1,min(i+18,len(dec.rows))):
            use = dec.rows[j]
            if j in dec.incoming or use.memory_write:
                break
            if use.flow=="return" or use.mnemonic=="int3":
                if base(reg)!="rax":
                    hits.append(None)
                break
            if use.flow=="call" and j==i+1 and not access.offset and access.arg==1 and reg in ("rax","r10","r11"):
                m = pattern.fullmatch(use.operands)
                if m and m[1]=="qword" and dec.vars.wide:
                    off = int(m[2] or "0",0)
                    if off%8==0 and off<1024:
                        dec.indirect[j] = off//8
                        dec.omit.add(i)
                        dec.evidence.append((j,"arg1","Possible virtual call",f"Indirect dispatch via table slot {off//8}"))
                break
            if use.flow!="fallthrough":
                break
            if any(base(r)==base(reg) for r in use.reads):
                _,_,source = use.operands.partition(", ")
                m = pattern.fullmatch(source)
                if not m or use.mnemonic not in ("mov","add","sub","xor","movzx","movsx"):
                    break
                offset,size = int(m[2] or "0",0),SIZE[m[1]]
                if offset%size or offset>512 or base(use.operands.split(",")[0])==base(reg) and use.mnemonic!="mov":
                    break
                hits.append((j,source,offset,size))
            if any(base(r)==base(reg) for r in use.writes):
                hits.append(None)
                break
        if not hits or hits[-1] is not None or len(hits)<3:
            continue
        hits.pop()
        fields = sorted({(offset,size) for _,_,offset,size in hits})
        if len(fields)<2 or any(a+b>c for (a,b),(c,_) in zip(fields,fields[1:])):
            continue
        kind,_ = rec.pointer[access.arg]
        if kind=="array":
            continue
        tag = f"Child_{access.arg}_{access.offset:x}"
        pointer = f"struct {tag} *"
        parent = f"arg{access.arg}"
        if kind=="struct":
            field = f"field_{access.offset:x}"
            old = next((k for k,(line,site) in enumerate(rec.layouts) if site==i and line.endswith(f" {field};")),None)
            if old is None:
                continue
            rec.layouts[old] = (f"    {pointer}{field};",i)
            parent += "->"+field
        else:
            rec.pointer[access.arg] = ("scalar",pointer)
            parent = "(*"+parent+")"
        layout = [(f"struct {tag} {{",i)]
        cursor = 0
        for offset,size in fields:
            site = next(k for k,_,o,_ in hits if o==offset)
            if offset>cursor:
                layout.append((f"    uint8_t pad_{cursor:x}[{offset-cursor}];",site))
            layout.append((f"    uint{size*8}_t field_{offset:x};",site))
            cursor = offset+size
        rec.layouts[:0] = layout+[("};",i)]
        dec.omit.add(i)
        dec.evidence.append((i,parent,pointer,"Pointer-sized load followed by distinct member accesses"))
        for j,source,offset,_ in hits:
            dec.nested[j,source] = f"{parent}->field_{offset:x}"

