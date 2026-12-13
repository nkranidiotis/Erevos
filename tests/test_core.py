
import hashlib
import json
import struct

import pytest

from erevos.pe import PEError, PEImage
from erevos.analysis import Decoder, compare_images
from erevos.trace import Trace, TraceError


def fixture(code=b"\x55\x89\xe5\x31\xc0\x75\x01\x90\xc3", name="demo.exe"):
    raw = bytearray(0x600)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 0x3c, 0x80)
    raw[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", raw, 0x84, 0x14c, 2, 0, 0, 0, 0xe0, 0x0102)
    opt = 0x98
    struct.pack_into("<H", raw, opt, 0x10b)
    struct.pack_into("<I", raw, opt + 16, 0x1000)
    struct.pack_into("<I", raw, opt + 28, 0x400000)
    struct.pack_into("<II", raw, opt + 56, 0x3000, 0x200)
    struct.pack_into("<I", raw, opt + 92, 16)
    table = opt + 0xe0
    struct.pack_into("<8sIIIIIIHHI", raw, table, b".text", len(code), 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", raw, table + 40, b".rdata", 0x40, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
    raw[0x200:0x200 + len(code)] = code
    raw[0x410:0x41b] = b"hello world"
    return PEImage(bytes(raw), name)


def test_pe_uses_file_backed_ranges_and_preserves_offsets():
    image = fixture()
    assert image.entry == 0x401000
    assert image.arch == "x86"
    assert image.offset(0x401008) == 0x208
    assert image.offset(0x401009) is None
    assert image.bytes_at(0x401008, 64) == b"\xc3"
    assert [(hit.va, hit.offset) for hit in image.strings() if hit.text == "hello world"] == [(0x402010, 0x410)]
    assert image.sha256 == hashlib.sha256(image.data).hexdigest()


def test_pe_rejects_truncated_headers():
    with pytest.raises(PEError):
        PEImage(b"MZ" + bytes(60), "invalid.exe")


def test_lift_has_address_provenance_branch_edges_and_unknowns():
    image = fixture()
    decoder = Decoder(image)
    rows = decoder.listing(image.entry)
    expected = {row.va: row for row in rows}
    assert expected[0x401000].raw == b"\x55"
    assert expected[0x401003].pseudo == "eax = 0; /* update flags */"
    assert expected[0x401005].flow == "branch"
    assert expected[0x401005].target == 0x401008
    assert "ZF == 0" in expected[0x401005].pseudo
    graph = decoder.blocks(rows)
    assert graph[0].successors == (0x401008, 0x401007)
    assert decoder.listing(0x402010) == ()


def test_comparison_checks_section_data_and_sha():
    reference = fixture()
    candidate = fixture(code=b"\x55\x89\xe5\x31\xc9\x75\x01\x90\xc3", name="changed.exe")
    result = compare_images(reference, candidate)
    assert not result.identical
    assert {row.name: row.status for row in result.sections} == {".text": "Changed", ".rdata": "Identical"}


def test_replay_checks_hash_and_preserves_recorded_order():
    image = fixture()
    events = [
        {"time_ms": 0, "source": "fixture", "event": "start", "rva": "0x1000", "registers": {"eax": "0x0"}},
        {"time_ms": 2, "source": "fixture", "event": "return", "rva": 0x1008},
    ]
    text = json.dumps({"schema": "erevos.trace.v1", "sample_sha256": image.sha256, "events": events})
    trace = Trace.parse(text, image.sha256)
    assert [(event.time_ms, event.rva) for event in trace.events] == [(0, 0x1000), (2, 0x1008)]
    assert trace.events[0].registers == (("eax", "0x0"),)
    with pytest.raises(TraceError, match="SHA-256"):
        Trace.parse(text, "0" * 64)
    with pytest.raises(TraceError, match="order"):
        Trace.parse(json.dumps({"schema": "erevos.trace.v1", "sample_sha256": image.sha256, "events": events[::-1]}), image.sha256)


def _fixture_64():
    data = bytearray(0x600)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 2, 0, 0, 0, 0xf0, 0x22)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x20b)
    struct.pack_into("<I", data, opt + 16, 0x1000)
    struct.pack_into("<Q", data, opt + 24, 0x140000000)
    struct.pack_into("<II", data, opt + 56, 0x3000, 0x200)
    struct.pack_into("<I", data, opt + 108, 16)
    struct.pack_into("<II", data, opt + 112 + 8, 0x2000, 40)
    struct.pack_into("<II", data, opt + 112 + 24, 0x2040, 12)
    table = opt + 0xf0
    struct.pack_into("<8sIIIIIIHHI", data, table, b".text", 7, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", data, table + 40, b".rdata", 0x100, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
    data[0x200:0x207] = b"\xff\x15\x9a\x10\x00\x00\xc3"
    struct.pack_into("<5I", data, 0x400, 0x2080, 0, 0, 0x20c0, 0x20a0)
    struct.pack_into("<III", data, 0x440, 0x1000, 0x1007, 0x2060)
    struct.pack_into("<Q", data, 0x480, 0x20e0)
    struct.pack_into("<Q", data, 0x4a0, 0x20e0)
    data[0x4c0:0x4cd] = b"kernel32.dll\x00"
    data[0x4e2:0x4ec] = b"WriteFile\x00"
    return PEImage(data, "example64.exe")


def test_x64_parser_boundaries_and_rip_relative_import():
    image = _fixture_64()
    assert image.arch == "x64"
    assert image.unwind == {0x140001000: 0x140001007}
    assert image.imports[0x1400020a0].label == "kernel32.dll!WriteFile"
    decoder = Decoder(image)
    decoder.index()
    call, ret = decoder.listing(image.entry)
    assert call.offset == 0x200 and ret.va == 0x140001006
    assert call.target == 0x1400020a0
    assert call.pseudo == "call WriteFile;"
    assert decoder.inbound[call.target] == {(image.entry, "call")}


def test_yara_reports_offsets_even_in_unmapped_file_bytes(tmp_path):
    from erevos.research import scan

    original = fixture()
    image = PEImage(original.data + b"overlay match", original.name)
    offset = len(original.data)
    path = tmp_path / "test.yar"
    path.write_text('rule Marker { strings: $text = "overlay match" condition: $text }')
    result = scan(image, [path])
    assert result.matches == 1
    assert result.hits[0].offset == offset
    assert result.hits[0].size == 13
    assert image.va_at_offset(offset) is None


def test_replay_rejects_bad_schema_registers_and_addresses():
    image = fixture()
    valid = {"time_ms": 15, "source": "dev", "event": "hello", "registers": {"r10": 5}}
    root = {"schema": "erevos.trace.v1", "sample_sha256": image.sha256, "events": [valid]}
    assert Trace.parse(json.dumps(root), image.sha256).events[0].registers == (("r10", "0x5"),)
    for field, value in (("rva", -2), ("time_ms", False), ("registers", {"rax": "45"})):
        bad = {**root, "events": [{**valid, field: value}]}
        with pytest.raises(TraceError):
            Trace.parse(json.dumps(bad), image.sha256)


def test_findings_separate_imports_from_decoded_calls():
    from erevos.insights import findings, describe
    image = _fixture_64()
    decoder = Decoder(image)
    assert findings(decoder)[0][3:] == ("Import only", 0x1400020a0)
    decoder.index()
    assert findings(decoder)[0][3:] == ("1 call site", image.entry)
    rows = decoder.listing(image.entry)
    assert "Filesystem" in describe(image, rows, decoder.blocks(rows))


def test_string_navigation_matches_listing():
    image = fixture(bytes.fromhex("68 10 20 40 00 c3"))
    decoder = Decoder(image)
    decoder.index()
    assert decoder.listing(image.entry)[0].data_reference == 0x402010
    assert decoder.inbound[0x402010] == {(image.entry, "string")}


def test_entropy_has_correct_bounds_and_provenance():
    from erevos.insights import entropy_rows
    image = fixture(bytes(range(256)) * 2)
    assert list(entropy_rows(image))[0] == (".text", 8.0, 512, 0x200)


def reconstruct(code, name="demo"):
    from erevos.decompile import decompile
    image = fixture(bytes.fromhex(code))
    rows = Decoder(image).listing(image.entry)
    source = decompile(rows, image.arch, name)
    assert len(source.row_to_line) == len(rows)
    assert len(source.line_to_row) == len(source.text.splitlines())
    assert all(0 <= i < len(rows) for i in source.line_to_row)
    assert all(0 <= i < len(source.line_to_row) for i in source.row_to_line)
    return source


def test_c_frame_arguments_locals_and_name_sanitization():
    src = reconstruct("55 89e5 83ec04 8b4508 8945fc 8b45fc c9 c3", "my-func<>")
    assert "uint32_t my_func__(uint32_t arg1)" in src.text
    assert "local_4 = result;" in src.text and "result = local_4;" in src.text
    assert "return result;" in src.text


def test_c_signed_diamond_and_mapping():
    src = reconstruct("55 89e5 8b4508 83f800 7e07 b801000000 eb05 b802000000 5d c3")
    assert "if ((int32_t)result > (int32_t)0)" in src.text
    assert "result = 1;\n    } else {\n        result = 2;" in src.text
    assert src.row_to_line[3] == src.row_to_line[4]
    assert src.line_to_row[src.row_to_line[4]] == 4


def test_c_while_pretest():
    src = reconstruct("31c0 83f805 7d03 40 ebf8 c3")
    assert "while ((int32_t)result < (int32_t)5) {" in src.text
    assert "result++;" in src.text and "goto " not in src.text


def test_c_do_while_and_reversed_layout():
    post = reconstruct("31c0 40 83f805 7cfa c3")
    assert "do {" in post.text and "} while (" in post.text
    assert "result++;" in post.text.splitlines()[post.row_to_line[1]]
    pre = reconstruct("31c0 eb01 40 83f805 7cfa c3")
    assert "while (" in pre.text and "do {" not in pre.text and "goto " not in pre.text


def test_c_branch_to_consumer_keeps_flags():
    src = reconstruct("eb02 85c0 7401 40 c3")
    assert "goto loc_401004;" in src.text
    assert "loc_401004:" in src.text and "ZF" in src.text
    assert 'asm("test eax, eax")' in src.text


def test_c_unsigned_and_unresolved():
    src = reconstruct("83f805 7301 40 ffe0")
    assert "(uint32_t)result < (uint32_t)5" in src.text
    assert 'asm("jmp eax");' in src.text


def test_c_import_and_empty_listing():
    from erevos.decompile import decompile
    image = _fixture_64()
    src = decompile(Decoder(image).listing(image.entry), "x64", "writer")
    assert "WriteFile(/* args unknown */)" in src.text
    assert decompile((), "x64", "empty").text == ""


def test_c_bounded_nesting():
    src = reconstruct("85c0 7401 40 " * 90 + "c3")
    assert src.text.count("if (") == 90



def test_c_x64_register_setup_and_stack():
    from erevos.decompile import decompile
    raw = bytearray(_fixture_64().data)
    code = bytes.fromhex("4883ec28 894c2420 8b4c2420 e800000000 4883c428 c3")
    raw[0x200:0x200+len(code)] = code
    struct.pack_into("<I", raw, 0x98+0xf0+8, len(code))
    struct.pack_into("<I", raw, 0x444, 0x1000+len(code))
    image = PEImage(bytes(raw), "frame.exe")
    rows = Decoder(image).listing(image.entry)
    src = decompile(rows, "x64", "frame")
    assert "uint32_t arg1" in src.text
    assert "stack_20 = arg1;" in src.text
    assert "(arg1 /* inferred */)" in src.text



def _source64(hex_code):
    from erevos.decompile import decompile
    raw = bytearray(_fixture_64().data)
    code = bytes.fromhex(hex_code)
    raw[0x200:0x200+len(code)] = code
    struct.pack_into("<I", raw, 0x98+0xf0+8, len(code))
    struct.pack_into("<I", raw, 0x444, 0x1000+len(code))
    image = PEImage(bytes(raw), "types.dll")
    rows = Decoder(image).listing(image.entry)
    return decompile(rows, image.arch, "read_value", image)


def test_typed_fields_signedness_padding_and_source():
    src = _source64("8b01 0fbf5104 03c2 034108 c3")
    assert "struct Record_1 *arg1" in src.text
    assert "int16_t field_4;" in src.text
    assert "uint8_t pad_6[2];" in src.text
    assert "arg1->field_8" in src.text
    assert src.line_to_row[src.text.splitlines().index("    int16_t field_4;")] == 1


def test_typed_index_width_and_shift():
    src = _source64("8b449108 c3")
    assert "uint32_t *arg1" in src.text
    assert "arg1[arg2 + 2]" in src.text
    assert src.text.startswith("uint32_t read_value")
    assert "arg1[" not in _source64("8b0451 c3").text


def test_overlay_recovery_and_binding():
    from erevos import type_library as lib
    src=_source64("8b01 0fb711 03c2 c3")
    assert "union Overlay_1" in src.text and "arg1->as_16" in src.text,src.text
    assert "Views1" in lib.parse(lib.infer(src,"Overlay_1"))
    t=lib.parse("union WordViews\nuint16_t low\nuint32_t full")["WordViews"]
    body=lib.apply(src,t.snapshot("Overlay_1"))
    assert "arg1->low" in body.text and "arg1->full" in body.text


def test_reject_overlaps_and_handle_register_clobbers():
    assert "struct " not in _source64("8b01 0fb74902 c3").text
    assert "struct " not in _source64("8b01 e800000000 8b4108 c3").text
    assert "struct " not in _source64("8b01 85d2 7403 488bca 8b4108 c3").text


def test_stack_arguments_and_caller_cleanup():
    assert "arg5" in _source64("4883ec28 8b442450 4883c428 c3").text
    assert "arg1" in reconstruct("8b442404 c3").text
    assert "(1, 2 /* inferred */)" in reconstruct("6a02 6a01 e800000000 83c408 c3").text
    assert "args unknown" in reconstruct("6a02 6a01 e800000000 c3").text


def test_switch_chain_and_duplicate_selector_rejection():
    code = "83f801 740d 83f802 740a 83f803 7407 31c0 c3 40 c3 48 c3 90 c3"
    src = reconstruct(code)
    from erevos import type_library as lib
    choice=lib.parse(lib.infer(src,"result"))["Choice_result"]
    typed=lib.apply(src,choice.snapshot("result"))
    assert "switch ((Choice_result)result)" in typed.text and "case Choice_result::Value_2:" in typed.text
    assert "switch (result)" in src.text and "default:" in src.text
    assert src.text.count("case ") == 3 and "goto" not in src.text
    assert "switch" not in reconstruct(code.replace("83f802", "83f801")).text


def test_absolute_table_case_validation():
    from erevos.decompile import decompile
    raw = bytearray(fixture(bytes.fromhex("83f801 770b ff248510204000 40 c3 48 c3 31c0 c3")).data)
    for target, success in ((0x40100e, True), (0x401001, False), (0x402000, False)):
        struct.pack_into("<II", raw, 0x410, 0x40100c, target)
        image = PEImage(raw, "case.dll")
        rows = Decoder(image).listing(image.entry)
        src = decompile(rows, image.arch, "cases", image)
        assert ("switch (" in src.text) is success
        if success:
            assert src.text.count("case ") == 2 and src.text.count("return ") == 3



def test_ssa_phi_same_and_different_constants():
    prefix = "85c9 7407 b803000000 eb05 "
    equal = reconstruct(prefix + "b803000000 83c002 c3")
    assert "result = 5;" in equal.text
    assert (5,"Merge","rax.phi6","φ(rax.3, rax.5)") in equal.flow
    unequal = reconstruct(prefix + "b804000000 83c002 c3")
    assert "result += 2;" in unequal.text
    assert "result = 5;" not in unequal.text


def test_ssa_loop_and_width():
    loop = reconstruct("31c0 83f805 7d03 40 ebf8 c3")
    assert not loop.unreached
    assert any(kind == "Merge" for _,kind,_,_ in loop.flow)
    assert not any(kind == "Branch" for _,kind,_,_ in loop.flow)
    assert "result = 1;" in reconstruct("b8ffffffff 83c002 c3").text


def test_ssa_unreached_code_remains_visible():
    src = reconstruct("31c0 85c0 7502 40 c3 48 c3")
    assert src.unreached == {5,6}
    assert "result--;" in src.text
    assert any(k == "Branch" and v == "Fall through" for i,k,v,_ in src.flow)


def test_partial_register_and_calls_kill_constants():
    for code in ("b803000000 b002 83c002 c3", "b803000000 e800000000 83c002 c3"):
        assert "result += 2;" in reconstruct(code).text


def test_sdk_match_and_return():
    from erevos.winapi import lookup
    from erevos.pe import Import
    from erevos.decompile import decompile
    assert lookup(Import(1,"custom.dll","WriteFile")) is None
    assert len(lookup(Import(1,"kernel32.dll","WriteFile")).args) == 5
    image = _fixture_64()
    rows = Decoder(image).listing(image.entry)
    src = decompile(rows, "x64", "writer", image)
    assert src.text.startswith("BOOL writer(")
    assert any("lpBuffer" in note for _,_,_,note in src.flow)


def test_x86_zero_arg_api_preserves_next_operation():
    from erevos.decompile import decompile
    from erevos.pe import Import
    image = fixture(bytes.fromhex("ff15 10204000 01c3 c3"))
    image.imports[0x402010] = Import(0x402010,"kernel32.dll","GetLastError")
    rows = Decoder(image).listing(image.entry)
    src = decompile(rows, "x86", "check", image)
    assert "GetLastError()" in src.text and "v_bx += result;" in src.text


def test_call_graph_groups_repeated_calls_and_inbound():
    from erevos.calls import neighbors
    image = fixture(bytes.fromhex("e806000000 e801000000 c3 31c0 c3"))
    decoder = Decoder(image)
    decoder.index()
    start = image.entry
    _, outgoing = neighbors(decoder, start, decoder.listing(start))
    assert outgoing[start+11] == [start,start+5]
    incoming, _ = neighbors(decoder,start+11,decoder.listing(start+11))
    assert incoming[start] == [start,start+5]



def test_fingerprint_covers_bytes_but_normalizes_call_displacement():
    from erevos.fingerprints import build_index,match,alignment
    def catalog(code):
        return build_index(Decoder(fixture(bytes.fromhex(code))))
    a = catalog("e810000000 c3")
    b = catalog("e820000000 c3")
    pair, = match(a,b)
    assert pair.status == "Normalized" and pair.left.digest != pair.right.digest
    assert [mode for mode,_,_ in alignment(pair)] == ["bytes","same"]
    assert match(a,a)[0].status == "Exact"


def test_function_match_ambiguous_duplicates():
    from dataclasses import replace
    from erevos.fingerprints import build_index,match
    a = build_index(Decoder(fixture()))
    p, = a.entries
    dup = replace(a,entries=(p,replace(p,va=p.va+200)),sha="other")
    pairs = match(a,dup)
    assert len(pairs)==3 and all(p.basis=="Ambiguous fingerprint" for p in pairs)
    assert all(not (p.left and p.right) for p in pairs)


def test_function_match_mutual_similarity_never_exact_for_literal_change():
    from erevos.fingerprints import build_index,match
    def catalog(n):
        return build_index(Decoder(fixture(bytes.fromhex(f"55 89e5 8b4508 83c0{n} 31c9 09c8 40 5d c3"))))
    pair, = match(catalog("02"),catalog("03"))
    assert pair.status=="Changed" and "tentative" in pair.basis and .78 <= pair.score < 1


def test_cross_arch_pairing_requires_export():
    from dataclasses import replace
    from erevos.fingerprints import build_index,match
    a = build_index(Decoder(fixture()))
    b = replace(a,arch="x64",sha="different")
    assert len(match(a,b))==2
    a=replace(a,entries=(replace(a.entries[0],export="Read"),))
    b=replace(b,entries=(replace(b.entries[0],export="Read",arch="x64"),))
    p,=match(a,b)
    assert p.status=="Cross-arch" and p.score is None


def test_function_suggestion_stays_independent_of_analyst_name():
    from erevos.fingerprints import profile
    decoder=Decoder(_fixture_64())
    p=profile(decoder,decoder.image.entry)
    assert p.suggestion=="calls_WriteFile" and "kernel32.dll!WriteFile" in p.reason
    decoder.names[p.va]="reviewed_name"
    q=profile(decoder,p.va)
    assert (p.digest,p.normalized)==(q.digest,q.normalized)


def test_aliases_are_token_scoped_and_mapping_is_preserved():
    from erevos.naming import allowed,apply_aliases
    from erevos.decompile import Source
    src = Source('arg1 = arg10; /* arg1 */\nasm("arg1");', (0,1),(0,1))
    out = apply_aliases(src,{"arg1":"index"})
    assert out.text=='index = arg10; /* arg1 */\nasm("arg1");'
    assert out.row_to_line==src.row_to_line and out.line_to_row==src.line_to_row
    assert not allowed("return") and not allowed("bad name") and allowed("price_index")



def test_entry_relative_stack_constant_and_phi():
    prefix = "4883ec28 85c9 740a c744242007000000 eb08 "
    tail = " 8b442420 4883c428 c3"
    same = _source64(prefix+"c744242007000000"+tail)
    assert any(k=="Merge" and v.startswith("stack_20.phi") for _,k,v,_ in same.flow)
    assert "result = 7;" in same.text
    assert "rsp -=" not in same.text and "rsp +=" not in same.text
    different = _source64(prefix+"c744242009000000"+tail)
    assert "result = stack_20;" in different.text


def test_stack_killed_by_unknown_store_or_call():
    for mid in ("8901","e800000000"):
        src = _source64("4883ec28 c744242007000000 "+mid+" 8b442420 4883c428 c3")
        assert "result = stack_20;" in src.text
        assert "result = 7;" not in src.text


def test_overlapping_stack_widths_are_not_propagated():
    src = _source64("4883ec28 c744242007000000 c644242101 8b442420 4883c428 c3")
    assert "result = 7;" not in src.text
    assert "stack_20" not in src.text


def test_nested_record_and_virtual_call_evidence():
    src = _source64("488b5108 8b4204 0302 0301 c3")
    assert "struct Child_1_8 *field_8;" in src.text
    assert "arg1->field_8->field_4" in src.text
    assert "arg1->field_8->field_0" in src.text
    src = _source64("488b01 ff5008 ffc0 c3")
    assert "virtual_call(arg1, 1" in src.text
    assert any("Possible virtual" in v for _,_,v,_ in src.evidence)


def test_select_idiom_and_line_provenance():
    src = _source64("83f90c 8d41fc 0f46c1 c3")
    assert "? arg1 : (arg1 - 4)" in src.text
    assert len(set(src.row_to_line[:3]))==1
    assert "?" not in _source64("83f90c 8d41fc 0f47c2 c3").text


def test_manual_prototype_validation():
    from erevos.signatures import parse
    sig = parse("int32_t calc(const char *arg1, uint32_t arg2)", "calc")
    assert sig.args == ("const char * arg1","uint32_t arg2")
    for value in ("int other(void)", "int calc(uint32_t arg2)", "void calc(void)\nmore", "int calc(...)", "x()"):
        with pytest.raises(ValueError):
            parse(value,"calc")

