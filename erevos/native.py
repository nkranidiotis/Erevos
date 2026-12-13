"""Read-only, file-backed ELF and Mach-O images for the shared decoder."""
import hashlib
from . import native_metadata as meta
from pathlib import Path
import struct
from .pe import PEImage, PEImageInfo, PEError, Section, Import, read_image, EXECUTABLE

MACH = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe")
FAT = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")


def check(ok, message="Malformed native binary or unsupported table size"):
    if not ok:
        raise PEError(message)


def open_native(path):
    path=Path(path)
    data=read_image(path)
    if data[:2]==b"MZ":
        return PEImage(data,path.name)
    return Native(data,path.name)


class Native(PEImage):
    def __init__(self,data,name):
        self.data=data
        self.name=name
        self.sha256=hashlib.sha256(data).hexdigest()
        self.image_base=self.entry=self.header_size=0
        self.offset0=0
        self.end=len(data)
        self.directories=()
        self.imports={}
        self.exports={}
        self.unwind={}
        self.arm_modes={}
        self.function_starts=[]
        self.start_source=""
        self.sections=[]
        self.dependencies=[]
        self.notes=[]
        self._strings=None
        self.strings_limited=False
        self.is_sysv=True
        magic=data[:4]
        if magic==b"\x7fELF":
            self.format="ELF"
            self.elf()
        elif magic in MACH+FAT:
            self.format="Mach-O"
            if magic in FAT:
                count=self.read(">I",4)[0]
                check(0<count<=64)
                wide=magic==FAT[1]
                for i in range(count):
                    cpu,_,off,length=self.read(">IIQQ" if wide else ">IIII",8+i*(32 if wide else 20))
                    if cpu in (7,0x1000007,0x100000c) and data[off:off+4] in MACH:
                        check(length>=32 and off+length<=self.end)
                        self.offset0,self.end=off,off+length
                        self.notes.append(f"Universal image · selected slice {i+1} of {count}")
                        break
                else:
                    raise PEError("No compatible Mach-O slice")
            self.mach()
        else:
            raise PEError("Expected Windows PE, little-endian ELF, Mach-O, APK or DEX")
        check(self.sections,"No file-backed sections")
        self.sections=tuple(sorted(self.sections,key=lambda s:s.rva))
        self._index_sections()
        meta.finalize(self)
        self.entry_rva=self.entry
        self.image_size=max(s.rva+s.virtual_size for s in self.sections)
        self._ptr="<Q" if self.pointer_size==8 else "<I"
        self.info=PEImageInfo(name,self.arch,0,self.entry,len(data),self.sha256)
        if not self.exports and not self.entry:
            first=next((s for s in self.sections if s.executable),None)
            if first:
                self.exports[first.rva]="code_start"
                self.notes.append("No code symbols · first executable section used as navigation anchor")

    def read(self,fmt,off):
        check(self.offset0<=off<=self.end-struct.calcsize(fmt))
        return struct.unpack_from(fmt,self.data,off)

    def label(self,start,size,index):
        if not 0<=index<size or start<self.offset0 or start+size>self.end:
            return ""
        off=start+index
        end=self.data.find(b"\0",off,min(off+512,start+size))
        return self.data[off:end].decode("utf8","replace") if end>off else ""

    def add(self,name,va,off,n,execute,write):
        if not n:
            return
        check(len(self.sections)<512 and self.offset0<=off<=self.end-n and va+n<=1<<64)
        flags=(EXECUTABLE if execute else 0)|(0x80000000 if write else 0)
        self.sections.append(Section(name,va,n,off,n,n,flags))

    def elf(self):
        check(len(self.data)>=52 and self.data[4] in (1,2) and self.data[5]==1,"Only little-endian ELF32/64 is supported")
        wide=self.data[4]==2
        self.pointer_size=8 if wide else 4
        typ,self.machine,_,self.entry,ph,sh,_,_,ps,pn,ss,sn,si=self.read("<HHIQQQIHHHHHH" if wide else "<HHIIIIIHHHHHH",16)
        check(typ in (2,3),"ELF requires an executable or shared object")
        self.arch={(3,False):"x86",(62,True):"x64",(183,True):"ARM64",(40,False):"ARM32"}.get((self.machine,wide))
        check(self.arch,"Unsupported ELF CPU")
        check(sn<=4096 and pn<=512 and (not sn or ss>=(64 if wide else 40)) and (not pn or ps>=(56 if wide else 32)))
        sections=[self.read("<IIQQQQIIQQ" if wide else "<10I",sh+i*ss) for i in range(sn)]
        def label(idx,index):
            if idx>=sn:return ""
            return self.label(sections[idx][4],sections[idx][5],index)
        for idx,s in enumerate(sections):
            key,kind,flags,addr,off,size=s[:6]
            if flags&2 and kind!=8 and size:
                self.add(label(si,key) or f"section_{idx}",addr,off,size,flags&4,flags&1)
        if not self.sections:
            for i in range(pn):
                p=self.read("<IIQQQQQQ" if wide else "<8I",ph+i*ps)
                if p[0]==1:
                    flags,off,va,length=(p[1],p[2],p[3],p[5]) if wide else (p[6],p[1],p[2],p[4])
                    self.add(f"LOAD_{i}",va,off,length,flags&1,flags&2)
            self.notes.append("Program headers only · symbol coverage limited")
        symbols={}
        states=set()
        budget=150000
        for idx,s in enumerate(sections):
            _,kind,_,_,off,n,link,_,_,stride=s
            if kind not in (2,11,6):continue
            check(stride>=(16 if wide else 8) if kind==6 else stride>=(24 if wide else 16))
            for j in range(min(n//stride,budget)):
                budget-=1
                pos=off+j*stride
                if kind==6:
                    tag,key=self.read("<QQ" if wide else "<II",pos)
                    if tag==1 and len(self.dependencies)<512:
                        self.dependencies.append(label(link,key))
                    continue
                if wide:
                    key,info,_,sec,addr,size=self.read("<IBBHQQ",pos)
                else:
                    key,addr,size,info,_,sec=self.read("<IIIBBH",pos)
                if info&15 not in (0,2,10):continue
                symbol=label(link,key)
                if not symbol:continue
                if self.machine==40 and 0<sec<sn and sections[sec][2]&4 and sections[sec][3]<=addr<sections[sec][3]+sections[sec][5]:
                    marker=symbol.split(".",1)[0]
                    if info&15==0 and marker in ("$a","$t","$d"):
                        self.arm_modes[addr]={"$a":"ARM32","$t":"ARMv7","$d":"data"}[marker]
                        continue
                if not sec:
                    symbols[idx,j]=symbol
                elif info&15 in (2,10) and sec<sn and sections[sec][2]&4:
                    if self.machine==40:
                        bit=addr&1
                        addr&=~1
                    if sections[sec][3]<=addr<sections[sec][3]+sections[sec][5] and len(self.exports)<12000:
                        if self.machine==40:
                            states.add(bit)
                            self.arm_modes.setdefault(addr,"ARMv7" if bit else "ARM32")
                        self.exports[addr]=symbol
                        if size and addr+size<=sections[sec][3]+sections[sec][5]:self.unwind[addr]=addr+size
        if self.machine==40:
            self.entry_mode="ARMv7" if self.entry&1 else "ARM32"
            if states=={1} or not states and self.entry&1:self.arch="ARMv7"
            self.entry &= ~1
        scanned_eh=False
        for s in sections:
            if not scanned_eh and s[1]==1 and s[2]&2 and label(si,s[0])==".eh_frame_hdr":
                scanned_eh=True
                self.function_starts=meta.eh_starts(self,s[3],s[4],s[5])
            if s[1] not in (4,9) or s[9]<(16 if wide else 8):continue
            for j in range(min(s[5]//s[9],budget)):
                budget-=1
                va,info=self.read("<QQ" if wide else "<II",s[4]+j*s[9])
                symbol=symbols.get((s[6],info>>(32 if wide else 8)))
                if symbol and len(self.imports)<16384:
                    self.imports[va]=Import(va,"ELF",symbol)
        meta.link_plt(self)
        if not budget:self.notes.append("Symbol and relocation index bounded")

    def mach(self):
        a=self.offset0
        wide=self.data[a:a+4]==MACH[0]
        self.pointer_size=8 if wide else 4
        _,self.machine,_,typ,n,cmdsize,_=self.read("<7I",a)
        self.arch={(7,False):"x86",(0x1000007,True):"x64",(0x100000c,True):"ARM64"}.get((self.machine,wide))
        check(self.arch and typ in (2,6,8),"Unsupported Mach-O CPU or file type")
        pos=a+(32 if wide else 28)
        last=pos+cmdsize
        check(last<=self.end and n<=4096)
        table=entry=indirect=starts=text_base=None
        slots=[]
        defined=[]
        for _ in range(n):
            cmd,size=self.read("<II",pos)
            check(size>=8 and pos+size<=last)
            if cmd==(25 if wide else 1):
                head,each=(72,80) if wide else (56,68)
                check(size>=head)
                if self.data[pos+8:pos+24].rstrip(b"\0")==b"__TEXT":
                    text_base=self.read("<Q" if wide else "<I",pos+24)[0]
                prot,count=self.read("<II",pos+head-12)
                check(head+count*each<=size and len(defined)+count<=2048)
                for i in range(count):
                    p=pos+head+i*each
                    key,_,addr,length,off=self.read("<16s16sQQI" if wide else "<16s16sIII",p)
                    flags=self.read("<I",p+(64 if wide else 56))[0]
                    code=bool(flags&0x80000400)
                    defined.append((addr,addr+length) if code else None)
                    if flags&255 in (6,7,8,16):
                        index,step=self.read("<II",p+(68 if wide else 60))
                        slots.append((addr,length,index,step if flags&255==8 else self.pointer_size))
                    if flags&255 not in (1,12,18):
                        self.add(key.partition(b"\0")[0].decode("ascii","replace"),addr,a+off,length,code,prot&2)
            elif cmd==0x26 and size>=16:
                starts=self.read("<II",pos+8)
            elif cmd==11 and size>=80:
                indirect=self.read("<II",pos+56)
            elif cmd==2 and size>=24:
                table=self.read("<4I",pos+8)
            elif cmd==0x80000028 and size>=24:
                entry=self.read("<Q",pos+8)[0]
            elif cmd in (12,0x80000018,0x8000001f,0x20,0x80000023) and size>=24:
                self.dependencies.append(self.label(pos,size,self.read("<I",pos+8)[0]))
            elif cmd in (0x21,0x2c) and size>=20:
                check(not self.read("<I",pos+16)[0],"Encrypted Mach-O code is unsupported")
            pos+=size
        if starts and text_base is not None:
            start,length=starts
            if length<=512*1024 and a+start+length<=self.end:
                self.function_starts=meta.uleb_starts(self.data[a+start:a+start+length],text_base)
        if text_base is not None and not self.function_starts:
            unwind=next((s for s in self.sections if s.name=="__unwind_info"),None)
            if unwind and unwind.mapped_size<=16*1024*1024:
                self.function_starts=meta.compact_starts(self.bytes_at(unwind.rva,unwind.mapped_size),text_base)
                self.start_source="__unwind_info"
        meta.mach_imports(self,table,indirect,slots)
        if entry is not None:self.entry=self.va_at_offset(a+entry) or 0
        if table:
            off,count,strings,sz=table
            for i in range(min(100000,count)):
                k,kind,sec,_,va=self.read("<IBBHQ" if wide else "<IBBHI",a+off+i*(16 if wide else 12))
                if kind&0xe0 or not 0<sec<=len(defined) or not defined[sec-1]:continue
                lo,hi=defined[sec-1]
                if not lo<=va<hi:continue
                name=self.label(a+strings,sz,k)
                if name and len(self.exports)<12000:self.exports[va]=name

