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

