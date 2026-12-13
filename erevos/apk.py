"""Static APK inventory. No filesystem extraction, external tools or execution."""
import hashlib
import io
import re
import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path
from xml.etree import ElementTree
from .triage import indicators
from .fileio import read_bounded

MIB = 1024*1024
ANDROID = "http://schemas.android.com/apk/res/android"


def require(ok, msg="Malformed or oversized Android metadata"):
    if not ok:
        raise ValueError(msg)


def u32(data, offset):
    return struct.unpack_from("<I",data,offset)[0]


def pool(data, header):
    count, _, flags, start = struct.unpack_from("<IIII",data,8)
    require(28<=header and count<=65536 and header+4*count<=start<=len(data))
    utf8=bool(flags & 256)
    def length(pos):
        if utf8:
            n=data[pos]
            return ((n&127)*256+data[pos+1],pos+2) if n&128 else (n,pos+1)
        n=struct.unpack_from("<H",data,pos)[0]
        return (((n&32767)<<16)+struct.unpack_from("<H",data,pos+2)[0],pos+4) if n&32768 else (n,pos+2)
    result=[]
    budget=8*MIB
    for i in range(count):
        pos=start+u32(data,header+i*4)
        size,pos=length(pos)
        if utf8:
            size,pos=length(pos)
        else:
            size*=2
        budget-=size
        require(budget>=0 and pos+size<=len(data))
        result.append(data[pos:pos+size].decode("utf-8" if utf8 else "utf-16le","replace")[:1024])
    return result


def manifest(data):
    if data.lstrip().startswith(b"<"):
        require(b"<!" not in data,"XML declarations other than the prolog are unsupported")
        root=ElementTree.fromstring(data)
        for node in root.iter():
            yield node.tag,{k.removeprefix("{"+ANDROID+"}"):v[:1024] for k,v in node.attrib.items()}
        return
    typ,pos,end=struct.unpack_from("<HHI",data)
    require(typ==3 and 8<=pos<=end<=len(data),"Invalid Android binary XML header")
    strings=[]
    while pos<end:
        tag,header,size=struct.unpack_from("<HHI",data,pos)
        require(8<=header<=size<=end-pos)
        if tag==1:
            strings=pool(data[pos:pos+size],header)
        elif tag==0x102:
            base=pos+header
            require(base+20<=pos+size)
            name=strings[u32(data,base+4)]
            start,stride,n=struct.unpack_from("<HHH",data,base+8)
            require(20<=start and stride>=20 and n<=512 and header+start+n*stride<=size)
            attrs={}
            for i in range(n):
                ns,key,raw,_,_,kind,val=struct.unpack_from("<IIIHBBI",data,base+start+i*stride)
                if ns!=0xffffffff and strings[ns]!=ANDROID:
                    continue
                if kind==3:
                    value=strings[val]
                elif kind==18:
                    value="true" if val else "false"
                elif kind in (1,2):
                    value=f"@0x{val:08x}"
                else:
                    value=strings[raw] if raw!=0xffffffff else str(val)
                attrs[strings[key]]=value
            yield name,attrs
        pos+=size


def dex(data,source,rows,warnings):
    require(len(data)>=112 and re.fullmatch(rb"dex\n0(?:35|37|38|39|40)\x00",data[:8]),
            "Unsupported or truncated DEX header")
    require(u32(data,32)==len(data) and u32(data,40)==0x12345678)
    strings,so,types,to=struct.unpack_from("<4I",data,56)
    methods,mo,classes,co=struct.unpack_from("<4I",data,88)
    for count,offset,width in ((strings,so,4),(types,to,4),(methods,mo,8),(classes,co,32)):
        require(offset+count*width<=len(data))
    rows.append(("DEX",source,f"{classes:,} class{'es' if classes!=1 else ''} · {methods:,} method IDs · {strings:,} strings",data[4:7].decode()))
    def string(i):
        require(i<strings)
        p=u32(data,so+4*i)
        for _ in range(5):
            p+=1
            if data[p-1]<128:
                break
        else:
            raise ValueError("Invalid DEX length")
        end=data.find(b"\0",p,p+1025)
        return data[p:end if end>=0 else p+1024].decode("utf8","replace"),p
    def typename(i):
        require(i<types)
        return string(u32(data,to+4*i))[0].removeprefix("L").removesuffix(";").replace("/",".")
    if strings>30000 or classes>500 or methods>1000:
        warnings.append(source+" · bounded class, method or string index")
    for i in range(min(strings,30000)):
        if len(rows)>=5500:
            warnings.append("DEX observation limit reached")
            return
        value,pos=string(i)
        if any(c in value for c in (".",":","@")):
            for hit in indicators(value,0,"utf8"):
                if hit.group=="Network":
                    rows.append(("Network",hit.kind,hit.value,f"{source} · string @ {pos:#x}"))
    for i in range(min(classes,500)):
        rows.append(("Classes",typename(u32(data,co+i*32)),"Defined class",source))
    for i in range(min(methods,1000)):
        owner,_,name=struct.unpack_from("<HHI",data,mo+i*8)
        rows.append(("Methods",string(name)[0],typename(owner),source+" · method ID"))


@dataclass
class Package:
    name:str
    sha256:str
    package:str
    rows:list
    warnings:list


def analyze(path):
    path=Path(path)
    data=read_bounded(path,256*MIB,"APK exceeds 256 MiB")
    rows,warnings=[],[]
    # Reject large central directories before ZipFile builds its object list.
    end=data.rfind(b"PK\x05\x06",max(0,len(data)-65557))
    require(end>=0 and end+22<=len(data),"Missing ZIP directory")
    total,central_size=struct.unpack_from("<HI",data,end+10)
    require(total<=40000 and central_size<=12*MIB,"APK directory exceeds indexing limits")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        entries=z.infolist()
        require(len(entries)<=40000,"Archive exceeds 40,000 entries")
        require(len({i.filename for i in entries})==len(entries),"Duplicate archive names")
        def read(info,limit):
            require(info.compress_type in (0,8) and info.file_size<=limit and not info.flag_bits&1,
                    "Unsupported compression, encryption or size")
            with z.open(info) as f:
                content=f.read(limit+1)
            require(len(content)==info.file_size)
            return content
        require("AndroidManifest.xml" in z.namelist(),"AndroidManifest.xml missing")
        nodes=manifest(read(z.getinfo("AndroidManifest.xml"),4*MIB))
        tag,root=next(nodes,("",{}))
        package=root.get("package","")
        require(tag=="manifest" and package,"Invalid Android package manifest")
        for key in ("package","versionName","versionCode"):
            if key in root:
                rows.append(("Manifest",key,root[key],"AndroidManifest.xml"))
        for index,(tag,attrs) in enumerate(nodes):
            if index>=10000 or len(rows)>=3000:
                warnings.append("Manifest index limited")
                break
            name=attrs.get("name","")
            if tag in ("uses-sdk","application"):
                for key in ("minSdkVersion","targetSdkVersion","label","debuggable","allowBackup","usesCleartextTraffic","networkSecurityConfig"):
                    if key in attrs:
                        rows.append(("Manifest",key,attrs[key],tag))
            elif tag.startswith("uses-permission"):
                rows.append(("Permissions",name.removeprefix("android.permission."),name,tag))
            elif tag in ("activity","activity-alias","service","receiver","provider"):
                rows.append(("Components",tag,name,"exported = "+attrs.get("exported","unspecified")))
            elif tag in ("action","category"):
                rows.append(("Intents",tag,name,"AndroidManifest.xml"))
        budget=96*MIB
        count=0
        for info in entries:
            name=info.filename
            if not re.fullmatch(r"classes(?:[0-9]+)?\.dex",name):
                continue
            count+=1
            if count>12 or len(rows)>=5500 or info.file_size>budget:
                warnings.append("DEX index limited")
                break
            budget-=info.file_size
            try:
                dex(read(info,48*MIB),name,rows,warnings)
            except (ValueError,IndexError,struct.error,zipfile.BadZipFile) as exc:
                warnings.append(f"{name} · {exc}")
        if not count:
            warnings.append("No standard classes*.dex entries")
        for info in entries:
            name=info.filename
            if name.startswith("lib/") and name.endswith(".so") and name.count("/")==2:
                rows.append(("Native",name.split("/")[1][:100],name[:512],f"{info.file_size:,} bytes"))
                if len(rows)>=8000:
                    warnings.append("Native inventory limited")
                    break
        if len(entries)>1500:
            warnings.append("First 1,500 archive entries shown")
        rows.extend(("Files",i.filename[:512],f"{i.file_size:,} bytes",f"CRC32 {i.CRC:08x}") for i in entries[:1500])
    rows.sort(key=lambda r:r[0] in ("Classes","Methods","Files"))
    return Package(path.name,hashlib.sha256(data).hexdigest(),package,rows,warnings)

