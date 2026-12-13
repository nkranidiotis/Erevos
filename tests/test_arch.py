"""Minimal Windows ARM fixtures independent of an external toolchain."""
import struct
import pytest
from test_core import fixture
from erevos.pe import PEError, PEImage
from erevos.analysis import Decoder
from erevos.decompile import decompile


def sample(machine, code, magic=None):
    raw=bytearray(fixture(bytes.fromhex(code)).data)
    opt=0x98
    struct.pack_into("<H",raw,0x84,machine)
    if machine==0xaa64:
        raw[opt+240:opt+320]=raw[opt+224:opt+304]
        struct.pack_into("<H",raw,0x94,240)
        struct.pack_into("<Q",raw,opt+24,0x180000000)
        struct.pack_into("<I",raw,opt+108,16)
    else:
        struct.pack_into("<I",raw,opt+16,0x1001)
    struct.pack_into("<H",raw,opt,magic or (0x20b if machine==0xaa64 else 0x10b))
    return PEImage(raw,"arm.dll")


@pytest.mark.parametrize("machine,code,arch,step",[
    (0xaa64,"2000000b c0035fd6","ARM64",4),
    (0x1c4,"0844 7047","ARMv7",2)])
def test_arm_header_and_return(machine,code,arch,step):
    im=sample(machine,code)
    assert im.arch==arch and im.entry==im.image_base+4096
    d=Decoder(im)
    assert not d.listing(im.entry+1)
    rows=d.listing(im.entry)
    assert [r.flow for r in rows]==["fallthrough","return"]
    assert rows[-1].offset==0x200+step
    src=decompile(rows,arch,"sum",im)
    assert "+" in src.text and ("return w0;" if arch=="ARM64" else "return r0;") in src.text
    assert "uint32_t arg1, uint32_t arg2" in src.text
    for i,line in enumerate(src.row_to_line):
        assert src.line_to_row[line]==i


def test_a64_branch_target_and_call_index():
    im=sample(0xaa64,"40000034 02000094 c0035fd6 c0035fd6")
    d=Decoder(im)
    d.index()
    start=im.entry
    rows=d.listing(start)
    assert "nzcv" not in rows[0].reads
    assert rows[0].target==start+8 and "w0 == 0" in rows[0].pseudo
    assert (start+4,"call") in d.inbound[start+12]
    assert start+12 in d.names and len(rows)==3
    assert set(d.blocks(rows)[0].successors)=={start+4,start+8}


def test_arm64_indirect_call_has_no_fixed_target():
    im=sample(0xaa64,"00013fd6 c0035fd6")
    row=Decoder(im).listing(im.entry)[0]
    assert row.flow=="call" and row.target is None


@pytest.mark.parametrize("machine,magic",[(0xaa64,0x10b),(0x1c4,0x20b),(0xa641,0x20b),(0x1c0,0x10b)])
def test_incompatible_headers(machine,magic):
    with pytest.raises(PEError):
        sample(machine,"00000000",magic)

