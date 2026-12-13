from types import SimpleNamespace
import base64
import pytest
from test_arch import sample
from erevos.analysis import Decoder, Instruction
from erevos.decompile import decompile
from erevos.pe import Import
from erevos.fingerprints import Index, Profile
from erevos.paths import prepare
from erevos import layouts, custom
from erevos.triage import decoded


@pytest.mark.parametrize("kind",["hex","base64","escaped","wide"])
def test_decoding(kind):
    url="https://docs.example.invalid/report"
    raw=url.encode("utf-16le" if kind=="wide" else "ascii")
    token={"hex":raw.hex(),"escaped":url.replace("://","%3A%2F%2F")}.get(kind,base64.b64encode(raw).decode())
    hit,=decoded("  "+token,100,"utf-16le")
    assert hit.value==url and hit.offset==104 and hit.kind=="URL"

def test_no_recursive_decode():
    assert not list(decoded(base64.b64encode(base64.b64encode(b"example.invalid")).decode(),0,"ascii"))
    assert not list(decoded("deadbeefcafebabe",0,"ascii"))

def test_arm_record_and_layout():
    im=sample(0xaa64,"010040b9 000440b9 c0035fd6")
    rows=Decoder(im).listing(im.entry)
    src=decompile(rows,im.arch,"read_point",im)
    assert "struct Record_1 * arg1" in src.text and "w0 = arg1->field_4;" in src.text
    value="Record_1 Point\n0 int32_t x\n4 int32_t y\n0x10 char label[32]"
    assert layouts.valid("layout",value)
    result=layouts.apply(src,{"layout":value})
    assert "struct Point * arg1" in result.text and "arg1->y" in result.text
    assert "char label[32];" in result.text and "pad_8[8]" in result.text
    assert len(result.text.splitlines())==len(result.line_to_row)
    assert [result.line_to_row[n] for n in result.row_to_line]==list(range(len(rows)))
    with pytest.raises(ValueError):custom.apply(src,"Record_1 Point\n0 uint64_t x")

@pytest.mark.parametrize("bad",["0 uint64_t x\n4 uint32_t y","1 uint32_t x","0 char label[0]",
                                "0 int32_t x\n4 char x","0 uint32_t return","0 char x[65537]"])
def test_invalid_layout(bad):
    assert not layouts.valid("layout","Custom Point\n"+bad)

def test_arm_simple_if():
    im=sample(0xaa64,"40000034 2000000b c0035fd6")
    src=decompile(Decoder(im).listing(im.entry),im.arch,"choose",im)
    assert "if (!(w0 == 0)) {" in src.text and "goto" not in src.text

def row(va,mn,ops="",target=None,writes=(),ref=None):
    return Instruction(va,0,b"",mn,ops,"","call" if mn=="call" else "fallthrough",
                       target,"",ref,(),writes)

def function(start,*rows):
    return Profile(start,f"sub_{start:X}","","x64",rows,"","",(),frozenset(),"","",False)

@pytest.mark.parametrize("kill",[False,True])
def test_three_calls_and_partial_register_clobber(kill):
    image=SimpleNamespace(arch="x64",format="PE",imports={99:Import(99,"kernel32.dll","CreateFileW")})
    decoder=SimpleNamespace(image=image,names={},strings={90:"notes.txt"})
    a=function(10,row(10,"lea","rdx, [rip + 8]",writes=("rdx",),ref=90),row(11,"call",target=20))
    b=function(20,row(20,"mov","rcx, rdx",writes=("rcx",)),
               row(21,"mov","cl, 1",writes=("cl",)) if kill else row(21,"nop"),row(22,"call",target=30))
    c=function(30,row(30,"call",target=99))
    idx=prepare(decoder,Index((a,b,c),False,"x64",""))
    result,=image.paths[10]
    assert result.sites==(11,22,30) and result.functions==(10,20,30)
    assert result.value==("" if kill else "notes.txt")
    assert idx.entries[0].suggestion=="via_CreateFileW"

def test_arm_field_matrix():
    """256 in-memory PE variants with known 32-bit field offsets."""
    import struct
    for slot in range(256):
        code=struct.pack("<II",0xb9400000 | (slot<<10),0xd65f03c0)
        im=sample(0xaa64,code.hex())
        d=Decoder(im)
        rows=d.listing(im.entry)
        src=decompile(rows,im.arch,"get_value",im)
        assert f"w0 = arg1->field_{4*slot:x};" in src.text
        assert "return w0;" in src.text
        assert src.line_to_row[src.row_to_line[0]]==0
        assert src.line_to_row[src.row_to_line[1]]==1
        assert layouts.apply(src,{"layout":f"Record_1 Point\n{4*slot} uint32_t value"}).text.count("arg1->value")==1
