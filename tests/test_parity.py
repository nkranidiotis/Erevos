import struct
import pytest
from erevos.native_metadata import uleb_starts,compact_starts
from erevos.arm_source import abi_signature
from erevos.signatures import parse


def test_delta_starts():
    assert uleb_starts(bytes([0x80,2,4,0,0]),0x1000)==(0x1100,0x1104)
    for bad in (b"\x80",b"\x01",b"\xff"*12+b"\0",b"\x80"*11+b"\x01\0"):
        assert not uleb_starts(bad,0)
    assert not uleb_starts(b"\x01\0",(1<<64)-1)


@pytest.mark.parametrize("kind",[2,3])
def test_unwind_pages(kind):
    data=struct.pack("<13I",1,28,0,28,0,28,2,0x100,52,0,0x180,0,0)
    if kind==2:
        data+=struct.pack("<IHH4I",2,8,2,0x100,0,0x120,0)
    else:
        data+=struct.pack("<IHHIII",3,12,2,0,0,0x01000020)
    assert compact_starts(data,0x4000)==(0x4100,0x4120)
    for i in range(len(data)):assert not compact_starts(data[:i],0)
    assert not compact_starts(data[:32]+b"\xff"*4+data[36:],0)


def test_arm_overrides():
    typed=parse("int64_t f(const uint8_t *arg1, int32_t arg2)","f")
    assert abi_signature(typed,True)==("x0",["x0","w1"])
    assert abi_signature(parse("void f(void)","f"),False)==(None,[])
    with pytest.raises(ValueError):abi_signature(typed,False)
    with pytest.raises(ValueError):abi_signature(parse("double f(void)","f"),True)
    with pytest.raises(ValueError):abi_signature(parse("int f("+", ".join(f"int arg{i}" for i in range(1,6))+")","f"),False)

