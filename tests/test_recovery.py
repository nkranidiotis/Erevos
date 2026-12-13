from test_core import _source64
from test_arch import sample
from erevos.analysis import Decoder
from erevos.decompile import decompile
from erevos.scalars import copies
from erevos.structured import regions,Unsupported
import pytest


def propagated(*items):
    body=[("",s,[n]) for n,s in enumerate(items)]
    copies(body)
    return [s for _,s,_ in body]


def test_phi_agreement_and_conflict():
    for value,expected in [("arg1","arg1"),("arg2","result")]:
        result=propagated("if (arg2 > 4) {","result = arg1;","} else {",f"result = {value};","}","return result;")
        assert result[-1]==f"return {expected};"


def test_reassigned_source_and_zero_trip_path():
    assert propagated("result = arg1;","arg1 = arg2;","return result;")[-1]=="return result;"
    assert propagated("result = arg1;","while (arg2 > 0) {","result = arg2;","arg2 = arg2 - 1;","}","return result;")[-1]=="return result;"


def test_nested_loop_copy_survives_only_if_invariant():
    body=propagated("v_stable = arg1;","result = arg1;","while (arg2 > 0) {",
                    "do {","v_copy = result;","result = result + v_stable;","} while (result < 2);",
                    "arg2 = arg2 - 1;","}","return result;")
    assert body[4]=="v_copy = result;" and body[5]=="result = result + arg1;"


def test_no_crossing_edge_rewrite():
    with pytest.raises(Unsupported):
        regions([("test","arg1 < 3",3,[0]),("jump","",4,[1]),
                 ("code","result = 1;",None,[2]),("code","result = 2;",None,[3])],[])


@pytest.mark.parametrize("op,typ,result",[("0fbec1","int8_t","int32_t"),("0fb7c1","uint16_t","uint32_t"),
                                          ("4863c1","int32_t","int64_t")])
def test_extended_arguments(op,typ,result):
    src=_source64(op+" c3")
    assert src.text.startswith(f"{result} read_value({typ} arg1)")
    assert "return arg1;" in src.text


def test_typed_array_index_and_width():
    assert "const int16_t *arg1" in _source64("0fbf0451 c3").text
    assert "const int16_t *arg1" not in _source64("0fbf0491 c3").text
    assert "const " not in _source64("8911 8b01 c3").text


def test_arm_signed_compare_predicate():
    im=sample(0xaa64,"1f000071 e0d79f1a c0035fd6")
    rows=Decoder(im).listing(im.entry)
    src=decompile(rows,im.arch,"positive",im)
    assert "bool positive(int32_t arg1)" in src.text and "arg1 > 0" in src.text


def test_arm_cmp_does_not_clobber_input():
    im=sample(0xaa64,"3f080071 c0035fd6")
    first=Decoder(im).listing(im.entry)[0]
    assert first.mnemonic=="cmp" and "w1" in first.reads and "w1" not in first.writes


def test_ccmp_fallback_truth_table():
    from erevos.arm_patterns import flag_condition
    for flags in range(16):
        for yes,no in (("eq","ne"),("hs","lo"),("hi","ls"),("gt","le"),("lt","ge")):
            assert flag_condition(yes,flags)!=flag_condition(no,flags)
    assert flag_condition("hi",2) and not flag_condition("hi",6)
