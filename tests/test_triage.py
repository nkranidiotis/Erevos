from test_core import fixture
from erevos.pe import PEImage
from erevos.triage import analyze, indicators, overlay, MAX_ROWS
import struct


def test_reject_invalid_addresses():
    assert not list(indicators("256.77.1.1 1.2.3.4.5 http://[broken",0,"ascii"))


def test_local():
    s=r"\\.\pipe\demo HKCU\Software\Demo"
    assert [f.kind for f in indicators(s,0,"ascii")]==["Pipe","Registry"]
    assert next(indicators(r"C:\Demo\example.exe",0,"ascii")).kind=="Path"


def test_wide_mapped_and_overlay():
    data=bytearray(fixture().data)
    value="see https://sample.invalid/x"
    data[0x400:0x400+len(value)*2]=value.encode("utf-16le")
    sample=PEImage(data+b"192.0.2.5 192.0.2.5","sample")
    sample.strings()
    result=analyze(sample,())
    rows={r.kind:r for r in result["rows"]}
    assert rows["URL"].offset==0x408
    assert rows["IPv4"].count==2 and rows["IPv4"].offset==0x600
    assert rows["Overlay"].offset==0x600
    assert result["hashes"]["SHA-256"]==sample.sha256


def test_certificate_boundaries():
    data=bytearray(fixture().data)
    struct.pack_into("<II",data,0x98+96+32,len(data),16)
    data+=struct.pack("<IHHQ",16,512,2,0)
    assert not list(overlay(PEImage(data,"certificate")))
    assert list(overlay(PEImage(data+b"123","tail")))==[(0x610,0x613)]


def test_embedded_and_sections():
    data=bytearray(fixture().data)
    struct.pack_into("<I",data,0x178+36,0xe0000020)
    image=PEImage(data+fixture().data,"two")
    rows=analyze(image,((".text",7.6,2048,512),))["rows"]
    assert {"W + X","High entropy","Embedded PE","Overlay"}<={r.kind for r in rows}
    assert next(r.offset for r in rows if r.kind=="Embedded PE")==len(data)


def test_limited():
    data=fixture().data+b"\0".join(f"a{i}.example".encode() for i in range(1500))
    result=analyze(PEImage(data,"many"),())
    assert result["limited"] and len(result["rows"])==MAX_ROWS



def test_versions_are_not_ipv4_findings():
    for text in ("6.0.0.0", "System.Core, Version=6.0.0.0, Culture=neutral",
                 'version="6.1.2.3"', '{"fileVersion": "1.2.3.4"}',
                 "Product Version: 2.4.1.7", "assemblyVersion('3.2.1.0')"):
        assert not list(indicators(text,0,"ascii")),text


def test_address_context_and_offsets_survive_version_filter():
    text="Version=6.0.0.0; host=6.0.0.0:443"
    hits=list(indicators(text,100,"utf-16le"))
    assert [(h.kind,h.value,h.offset) for h in hits]==[("IPv4","6.0.0.0",100+2*text.rindex("6.0.0.0"))]
    for text in ("6.0.0.0/8","6.0.0.0:80","IP: 6.0.0.0","0.0.0.0","127.0.0.1",
                 "192.0.2.0","10.0.0.0/8","1.2.3.4","server=6.0.0.0"):
        assert [h.kind for h in indicators(text,0,"ascii")]==["IPv4"],text
    assert [h.kind for h in indicators("https://6.0.0.0/docs",0,"ascii")]==["URL"]


def test_version_filter_across_encoded_and_plain_strings():
    from erevos.triage import decoded
    assert not list(decoded(b"Version=6.2.3.4".hex(),0,"ascii"))
    data=(fixture().data+b"\0"+"6.0.0.0".encode("utf-16le")
          +b"\0\0Version=1.2.3.4\0" + b"192.0.2.8")
    hits=analyze(PEImage(data,"versions.dll"),())["rows"]
    assert [h.value for h in hits if h.kind=="IPv4"]==["192.0.2.8"]
