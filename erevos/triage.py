"""Read-only, bounded triage. Findings are observations, never a malware verdict."""
from dataclasses import dataclass, asdict
from hashlib import md5, sha1
from ipaddress import IPv4Address
from urllib.parse import urlsplit
import base64
from urllib.parse import unquote_to_bytes
import json
import re
from .session import atomic_write

MAX_ROWS = 1200
NETWORK = re.compile(
    r"(?P<URL>https?://[^\s<>\"']{1,1024})|"
    r"(?P<IPv4>(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]))|"
    r"(?P<Email>(?<![\w.+-])[\w.+-]{1,64}@[\w.-]{1,180}\.[a-z]{2,24}\b)|"
    r"(?P<Domain>(?<![\w.-])(?:[a-z0-9][a-z0-9-]{0,62}\.){1,8}"
    r"(?:com|org|net|info|dev|io|biz|co|xyz|ru|cn|uk|de|gr|test|invalid|example|online|cloud)\b(?!\.\w))|"
    r"(?P<Registry>\b(?:HKCU|HKLM|HKCR|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER)\\[^\r\n\"']{2,512})|"
    r"(?P<Pipe>\\\\\.\\pipe\\[^\s\"']{1,200})|"
    r"(?P<Path>\b[a-z]:\\[^\r\n\"<>|]{2,400})",re.I|re.ASCII)


@dataclass(frozen=True)
class Finding:
    group: str
    kind: str
    value: str
    context: str
    offset: int
    count: int = 1

    def columns(self):
        return (self.group,self.kind,self.value,self.context,str(self.count),hex(self.offset))


# Version metadata and IP literals share the same four-octet syntax.
# Match only the adjacent field so one label cannot mask later endpoints.
_FIELD_END = r"""[\s"'=:([_-]*\Z"""
_VERSION_FIELD = re.compile(
    r"\b(?:(?:file|product|assembly|runtime|target|minimum|os)[ _-]*)?"
    r"(?:version|ver\.?|build|revision)" + _FIELD_END, re.I | re.ASCII)

def _version_literal(text, match, address):
    before=text[max(0,match.start()-80):match.start()]
    if _VERSION_FIELD.search(before):
        return True
    # A standalone major.0.0.0 is a common assembly version. Preserve
    # 0.0.0.0 and values embedded in hosts, ports or network prefixes.
    if not address.packed[0] or address.packed[1:]!=b"\0\0\0":
        return False
    return len(text)<=80 and text.strip(" \t\r\n\"'()[]")==match[0]


def indicators(text,start,encoding):
    stride=2 if encoding=="utf-16le" else 1
    for m in NETWORK.finditer(text):
        kind=m.lastgroup
        value=m.group().rstrip(".,;)] ")
        try:
            if kind=="IPv4":
                if _version_literal(text,m,IPv4Address(value)):
                    continue
            if kind=="URL":
                parsed=urlsplit(value)
                if not parsed.hostname:
                    continue
                _=parsed.port
        except ValueError:
            continue
        category="Local" if kind in ("Registry","Pipe","Path") else "Network"
        yield Finding(category,kind,value,encoding,start+m.start()*stride)


TOKEN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{12,1024}={0,2}(?![A-Za-z0-9+/_=-])")
PERCENT = re.compile(r"""[^\s"'<>]{0,256}%[a-fA-F0-9]{2}[^\s"'<>]{0,512}""")

def decoded(text,start,encoding):
    """Report only recognisable indicators and point to the parent token."""
    stride=2 if encoding=="utf-16le" else 1
    for pattern in (TOKEN,PERCENT):
        if pattern is PERCENT and "%" not in text:continue
        for match in pattern.finditer(text):
            token=match[0]
            try:
                if pattern is PERCENT:
                    kind,raw="URL escape",unquote_to_bytes(token)
                elif re.fullmatch(r"(?:[a-fA-F0-9]{2})+",token):
                    kind,raw="Hex",bytes.fromhex(token)
                else:
                    kind="Base64"
                    raw=base64.b64decode(token+"="*(-len(token)%4),altchars=b"-_",validate=True)
                value=raw.decode("utf-16le" if raw[1:2]==b"\0" else "utf8")
            except ValueError:
                continue
            if not value.isprintable():continue
            for hit in indicators(value,0,"ascii"):
                if kind=="URL escape" and hit.value in token:continue
                yield Finding(hit.group,hit.kind,hit.value,f"{kind} · {encoding} token",start+match.start()*stride)


def overlay(image):
    end=max([image.header_size]+[s.raw_offset+s.raw_size for s in image.sections if s.raw_size and s.raw_offset])
    size=len(image.data)
    cert,n=image.directory(4)
    if end>=size:
        return
    if end<=cert and n>=8 and cert+n<=size and 8<=int.from_bytes(image.data[cert:cert+4],"little")<=n:
        if cert>end:
            yield end,cert
        end=cert+n
    if end<size:
        yield end,size


def structure(image,entropy,tails):
    data=image.data
    for s in image.sections:
        if not (0<s.raw_offset<len(data) and s.raw_size):
            continue
        if s.executable and s.flags & 0x80000000:
            yield Finding("Review","W + X",s.name,"Writable executable section",s.raw_offset)
        if s.name.upper().startswith(("UPX0","UPX1",".ASPACK",".MPRESS")):
            yield Finding("Review","Section name",s.name,"Packer-like name only",s.raw_offset)
    for name,h,n,off in entropy:
        if n>=1024 and h>=7.4:
            yield Finding("Review","High entropy",f"{name} · {h:.2f} bits/byte",f"{n:,} B sampled · compression possible",off)
    for a,b in tails:
        yield Finding("Review","Overlay",f"{b-a:,} trailing bytes","Also common in installers",a)
    pos=2
    for _ in range(512):
        pos=data.find(b"MZ",pos)
        if pos<0:
            break
        offset=pos
        pos+=2
        pe=int.from_bytes(data[offset+60:offset+64],"little")
        p=offset+pe
        if 64<=pe<=1048576 and p+26<=len(data) and data[p:p+4]==b"PE\0\0" and data[p+24:p+26] in (b"\x0b\x01",b"\x0b\x02"):
            yield Finding("Review","Embedded PE","MZ + PE header","Header candidate only",offset)


def analyze(image,entropy):
    rows={}
    tails=list(overlay(image)) if image.format=="PE" else []
    mapped=image.strings()
    limited=image.strings_limited or any(len(h.text)>=400 for h in mapped)
    def add(f):
        key=(f.kind,f.value,f.context if f.group!="Review" else f.offset)
        if key in rows:
            old=rows[key]
            rows[key]=Finding(old.group,old.kind,old.value,old.context,old.offset,old.count+1)
        elif len(rows)<MAX_ROWS:
            rows[key]=f
        else:
            return False
        return True
    for f in structure(image,entropy,tails):
        if not add(f):
            limited=True
            break
    def strings():
        nonlocal limited
        for hit in mapped:
            yield hit.text,hit.offset,hit.encoding
        budget=2*1024*1024
        remaining=5000
        for a,b in tails:
            end=min(b,a+budget)
            budget-=end-a
            limited |= end<b
            for pattern,enc in ((rb"[\x20-\x7e]{5,1024}","ascii"),(rb"(?:[\x20-\x7e]\x00){5,1024}","utf-16le")):
                for m in re.finditer(pattern,image.data[a:end]):
                    if not remaining:
                        limited=True
                        return
                    remaining-=1
                    yield m.group().decode(enc),a+m.start(),enc
    for value,off,enc in strings():
        if not all(add(f) for scan in (indicators,decoded) for f in scan(value,off,enc)):
            limited=True
            break
    return dict(hashes={"SHA-256":image.sha256,"SHA-1":sha1(image.data,usedforsecurity=False).hexdigest(),
                        "MD5":md5(image.data,usedforsecurity=False).hexdigest()},
                limited=limited,rows=tuple(rows.values()))


def export(path,panel):
    result=panel.image.triage
    data=dict(schema="erevos.triage.v1",sample=panel.image.name,format=panel.image.format,architecture=panel.image.arch,hashes=result["hashes"],
              intelligence=asdict(panel.assessment) if getattr(panel,"assessment",None) else None,
              limited=result["limited"],observations=[asdict(f) for f in result["rows"]],
              paths=[asdict(f) for group in getattr(panel.image,"paths",{}).values() for f in group],
              paths_limited=getattr(panel.image,"paths_limited",False),
              bindings=[dict(caller=root,**asdict(f)) for root,items in getattr(panel.image,"bindings",{}).items() for f in items],
              capabilities=[dict(category=c,interpretation=m,api=a,evidence=e,va=hex(v))
                            for c,m,a,e,v in panel.findings],
              attack_candidates=[asdict(t) for t in panel.techniques],
              yara=asdict(panel.rule_result) if panel.rule_result else None,
              scope="Static evidence only. Network strings do not establish connections or malicious intent.")
    atomic_write(path,json.dumps(data,ensure_ascii=False,indent=2).encode())

