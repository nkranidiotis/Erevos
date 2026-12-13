from pathlib import Path
import re,random,tracemalloc
import pytest
from erevos.pe import PEImage,Section,wide_spans,MAX_STRINGS,PEError
from erevos.fileio import read_bounded


def make_image(data,sections):
    im=PEImage.__new__(PEImage)
    im.image_base=0x1000
    im.sections=sections
    im.data=data
    im._strings=None
    im.strings_limited=False
    im._index_sections()
    return im


def section(rva,n,off=0):
    return Section("test",rva,n,off,n,n,0)


def test_offset_index_matches_linear():
    for sections in ([section(44,17),section(4,8),section(31,13)],
                     [section(41,8),section(40,8),section(44,17),section(0,0)]):
        im=make_image(b"",sections)
        for i in range(-1,66):
            expected=next((s for s in sections if s.rva<=i<s.rva+s.mapped_size),None)
            assert im.section_at(i+im.image_base) is expected


def test_width_and_section_boundaries():
    rng=random.Random(44)
    parts=[b"K\0"*n for n in (1,4,5,399,400,1023,1024,1025,2048,2049,3067)]
    parts.extend(rng.randbytes(77) for _ in range(90))
    rng.shuffle(parts)
    data=b"prefix"+b"\x01".join(parts)+b"\0suffix"
    end=len(data)-6
    want=[m.span() for m in re.compile(rb"(?:[\x20-\x7e]\x00){5,}").finditer(data,6,end)]
    assert list(wide_spans(data,6,end))==want
    im=make_image(data,[section(44,end-6,6)])
    hits=im.strings()
    assert im.strings() is hits
    assert [(h.offset,h.va,h.text) for h in hits if h.encoding=="utf-16le"]==[
        (a,0x1000+44+a-6,data[a:min(b,a+800)].decode("utf-16le")) for a,b in want]
    assert all(6<=h.offset<end for h in hits)


def test_long_wide_run_and_string_budget():
    data=b"K\0"*(2**21)
    im=make_image(data,[section(0,len(data))])
    tracemalloc.start()
    try:
        assert len(im.strings())==1 and im.strings()[0].text=="K"*400
        assert tracemalloc.get_traced_memory()[1]<1024*1024
    finally:tracemalloc.stop()
    data=b"hello\0"*10000
    im=make_image(data,[section(0,len(data))])
    assert len(im.strings())==MAX_STRINGS and im.strings_limited


def test_read_limits(tmp_path,monkeypatch):
    file=tmp_path/"sample.bin"
    file.write_bytes(b"012345")
    assert read_bounded(file,6,"limit")==b"012345"
    with pytest.raises(PEError,match="limit"):read_bounded(file,5,"limit",PEError)
    from types import SimpleNamespace
    for n in (5,7):
        monkeypatch.setattr("erevos.fileio.os.fstat",lambda fd:SimpleNamespace(st_size=n))
        with pytest.raises(ValueError,match="changed"):read_bounded(file,8,"limit")

