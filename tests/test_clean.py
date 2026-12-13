from test_core import reconstruct
from erevos.scalars import simplify, liveness


def test_conditional_move_signedness_and_binding():
    src=reconstruct("83f80d 0f42c1 c3")
    assert "(uint32_t)result < (uint32_t)0xd ? v_cx : result;" in src.text
    assert "return result;" in src.text and "asm(" not in src.text
    assert src.row_to_line[0]==src.row_to_line[1]
    signed=reconstruct("83f80d 0f4cc1 c3")
    assert "(int32_t)result < (int32_t)0xd" in signed.text


def test_preserve_conditional_reads_and_shared_flags():
    assert 'asm("cmovb eax, dword ptr [ecx]")' in reconstruct("83f80d 0f4201 c3").text
    assert 'asm("cmp eax, 0xd")' in reconstruct("83f80d 0f42c1 0f44c2 c3").text


def test_setcc_returns_low_byte():
    src=reconstruct("85c0 0f95c0 c3")
    assert "LOW8(result) = (result != 0);" in src.text
    assert "return LOW8(result);" in src.text


def test_next_address_is_fallthrough():
    assert "goto" not in reconstruct("eb00 31c0 c3").text


def body(*items):
    return [("    ",s,[i]) for i,s in enumerate(items)]


def test_live_else_path():
    items=body("result = 7;","if (arg1 == 0) {","result = 8;","}","return result;")
    assert "result" in liveness(items)[0]
    assert any(s=="result = 7;" for _,s,_ in simplify(items))


def test_loop_carried_value():
    items=body("v_dx = 0;","do {","v_dx = v_dx + 1;","} while (v_dx < 10);","return v_dx;")
    assert "v_dx" in liveness(items)[2]
    assert any(s=="v_dx = 0;" for _,s,_ in simplify(items))

