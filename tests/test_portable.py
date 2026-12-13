from pathlib import Path
import struct
import pytest
from erevos.native import Native
from erevos.pe import PEError,PEImage
from erevos.analysis import Decoder
from erevos.session import AnnotationStore
from erevos.decompile import Source,decompile
from erevos import layouts
from test_core import fixture


def stripped():
    data=bytearray(0x108)
    data[:6]=b"\x7fELF\x02\x01"
    struct.pack_into("<HHIQQQIHHHHHH",data,16,2,62,1,0x401000,64,0,0,64,56,1,0,0,0)
    struct.pack_into("<IIQQQQQQ",data,64,1,5,0x100,0x401000,0,8,8,4096)
    data[0x100:]=bytes.fromhex("8d 04 37 c3 cc cc cc cc")
    return bytes(data)


def test_file_backed_segment_and_abi():
    im=Native(stripped(),"example")
    d=Decoder(im)
    assert im.offset(im.entry)==256 and im.va_at_offset(256)==im.entry
    assert im.offset(im.entry+8) is None
    src=decompile(d.listing(im.entry),im.arch,"sum",im)
    assert "arg1 + arg2" in src.text


@pytest.mark.parametrize("cut",[0,3,4,7,16,32,49,53,60,63,64,65,112,119,120,255,262,263])
def test_truncated_elf(cut):
    with pytest.raises(PEError):
        Native(stripped()[:cut],"short")


@pytest.mark.parametrize("header",[b"\xcf\xfa\xed\xfe",b"\xca\xfe\xba\xbe",b"\xce\xfa\xed\xfe",b"\xca\xfe\xba\xbf"])
def test_mach_bounds(header):
    with pytest.raises(PEError):
        Native(header+b"\xff"*128,"invalid")


def test_seventh_argument():
    from erevos.recovery import _stack_arg,SYSV
    assert _stack_arg("rsp + 8",{"sp":0},True,SYSV)==7
    assert _stack_arg("rsp + 8",{"sp":0},True) is None
    assert _stack_arg("rsp + 0x28",{"sp":0},True)==5


def test_cache_invalidates_call_label():
    im=fixture(b"\xe8\x01\x00\x00\x00\xc3\xc3")
    d=Decoder(im)
    d.index()
    a=im.entry
    original=d.listing(a)
    assert d.listing(a) is original
    d.names[a+6]="new_name"
    assert d.listing(a)[0].reference=="new_name"
    assert d.listing(a,limit=1)==()


def test_structure_width_and_scope(tmp_path):
    text="struct Record_1 {\n    uint32_t field_0;\n};\nreturn arg1->field_0 + arg2->field_0;"
    src=Source(text,(0,0,0,0),(3,))
    ann=AnnotationStore("test",tmp_path)
    ann.structures[42]={"Record_1.field_0":"int32_t left"}
    ann.save()
    applied=layouts.apply(src,ann.structures[42])
    assert "int32_t left;" in applied.text and "arg1->left + arg2->field_0" in applied.text
    assert layouts.apply(src,{"Record_1.field_0":"int64_t wrong"}).text==text
    assert ann.step() and not ann.structures
    assert ann.step(True) and ann.structures[42]
    with pytest.raises(ValueError):
        ann.restore({"structures":{"1":{"bad":"something"}}})

