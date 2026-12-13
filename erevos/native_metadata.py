"""Optional file-backed function indexes. Treat starts as hints, never as exports."""
from bisect import bisect_right
from struct import unpack_from
from .pe import Import


def uleb_starts(data,base):
    """LC_FUNCTION_STARTS uses deltas from __TEXT, terminated by zero."""
    result=[]
    value=shift=0
    for byte in data:
        if shift>63 or shift==63 and byte>1:return ()
        value|=(byte&127)<<shift
        if byte&128:
            shift+=7
            continue
        if not value:return tuple(result)
        base+=value
        if base>=1<<64 or len(result)>=32768:return ()
        result.append(base)
        value=shift=0
    return ()


def eh_starts(image,va,off,length):
    # v1 PC-relative sdata4 .eh_frame, udata4 count, data-relative sdata4 pairs.
    data=image.data
    if length<12 or data[off:off+4]!=b"\x01\x1b\x03\x3b":return ()
    rel,count=unpack_from("<iI",data,off+4)
    if count>32768 or 12+8*count>length:return ()
    frame=image.section_at(va+4+rel)
    if not frame or frame.executable:return ()
    result=[]
    for i in range(count):
        addr,fde=unpack_from("<ii",data,off+12+i*8)
        addr+=va
        if result and addr<=result[-1]:return ()
        if not va+4+rel<=va+fde<=frame.rva+frame.mapped_size-8:return ()
        result.append(addr)
    return result


def finalize(image):
    code=sorted((s.rva,s.rva+s.mapped_size) for s in image.sections if s.executable)
    if not code:return
    starts=[a for a,_ in code]
    def contains(va):
        i=bisect_right(starts,va)-1
        return i>=0 and va<code[i][1]
    if image.machine==40:
        if image.entry and contains(image.entry):
            image.arm_modes.setdefault(image.entry,image.entry_mode)
        for lo,hi in code:
            image.arm_modes.setdefault(lo,image.arch)
        image.arm_modes={va:m for va,m in image.arm_modes.items() if contains(va)}
        if {"ARM32","ARMv7"}<=set(image.arm_modes.values()):
            image.notes.append("Mixed ARM / Thumb · decoding follows ELF mapping and function symbols")
    image.function_starts=tuple(sorted({va for va in image.function_starts if contains(va)}))
    if image.function_starts:
        label=image.start_source or ("LC_FUNCTION_STARTS" if image.format=="Mach-O" else ".eh_frame_hdr")
        image.notes.append(f"{label} · {len(image.function_starts)} executable starts")


def mach_imports(image,table,indirect,slots):
    if not table or not indirect:return
    off,count,strings,sz=table
    base,n=indirect
    first=image.offset0
    length=image.end-first
    stride=16 if image.pointer_size==8 else 12
    if base+4*n>length or off+count*stride>length:return
    budget=65536
    for va,size,index,step in slots:
        if not step or size%step or index+size//step>n:continue
        for i in range(min(budget,size//step)):
            budget-=1
            if len(image.imports)>=16384:return
            symbol,=image.read("<I",first+base+4*(index+i))
            if symbol>=count:continue
            key,kind,sec,desc=image.read("<IBBH",first+off+symbol*stride)
            if kind!=1 or sec:continue
            name=image.label(first+strings,sz,key)
            ordinal=desc>>8
            lib=image.dependencies[ordinal-1] if 1<=ordinal<=min(253,len(image.dependencies)) else "Mach-O"
            addr=va+i*step
            if name:image.imports[addr]=Import(addr,lib,name)



def compact_starts(data,base):
    """Mach-O compact unwind v1. The last first-level entry is a sentinel."""
    if len(data)<28:return ()
    version,_,_,_,_,index,count=unpack_from("<7I",data)
    if version!=1 or not 2<=count<=4096 or index+count*12>len(data):return ()
    result=[]
    for i in range(count-1):
        first,page,_,end=unpack_from("<4I",data,index+i*12)
        if first>=end or not page or page+8>len(data):return ()
        kind,start,n=unpack_from("<IHH",data,page)
        stride=4 if kind==3 else 8
        if kind not in (2,3) or start<(12 if kind==3 else 8) or len(result)+n>32768:return ()
        if start+n*stride>min(4096,len(data)-page):return ()
        for j in range(n):
            value,=unpack_from("<I",data,page+start+j*stride)
            offset=first+(value&0xffffff) if kind==3 else value
            if not first<=offset<end or result and base+offset<=result[-1]:return ()
            result.append(base+offset)
    return tuple(result)


def link_plt(image):
    """Only attach a stub when its decoded slot matches an indexed relocation."""
    if image.arch not in ("x64","ARM64","x86"):return
    slots=dict(image.imports)
    budget=65536
    for s in image.sections:
        if s.name not in (".plt",".plt.sec",".plt.got") or not s.executable:continue
        stride=8 if s.name==".plt.got" else 16
        for i in range(min(budget,s.mapped_size//stride)):
            budget-=1
            if len(image.imports)>=32768:return
            va=s.rva+i*stride
            pos=s.raw_offset+i*stride
            if image.arch=="ARM64":
                if stride!=16:continue
                a,b,c,d=unpack_from("<4I",image.data,pos)
                if (a&0x9f00001f!=0x90000010 or b&0xffc003ff!=0xf9400211
                        or c&0xffc003ff!=0x91000210 or d!=0xd61f0220):continue
                pages=((a>>29)&3)|(((a>>5)&0x7ffff)<<2)
                if pages>=1<<20:pages-=1<<21
                slot=(va&~4095)+pages*4096+((b>>10)&4095)*8
            else:
                skip=4 if image.data[pos:pos+4] in (b"\xf3\x0f\x1e\xfa",b"\xf3\x0f\x1e\xfb") else 0
                if skip+6>stride or image.data[pos+skip:pos+skip+2]!=b"\xff\x25":continue
                slot=unpack_from("<i",image.data,pos+skip+2)[0]
                slot=slot+va+skip+6 if image.arch=="x64" else slot&0xffffffff
            linked=slots.get(slot)
            if linked:image.imports[va]=Import(va,linked.library,linked.symbol)
