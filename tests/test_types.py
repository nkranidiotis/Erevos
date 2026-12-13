import pytest
from erevos import type_library as lib,layouts
from erevos.decompile import Source
from erevos.session import AnnotationStore


def source(text):
    indices=tuple(range(len(text.splitlines())))
    return Source(text,indices,indices)


def test_scoped_cases():
    raw=source("""int f(uint32_t arg1, uint32_t arg2) {
    switch (arg1) {
    case 0:
        switch (arg2) {
        case 5: break;
        }
    case 1: break;
    }
    switch (arg2) {
    case 1: break;
    }
}""")
    assert lib.parse(lib.infer(raw,"arg1"))["Choice1"].values=={0:"Value_0",1:"Value_1"}
    binding=lib.parse(lib.EXAMPLE)["State"].snapshot("arg1")
    assert "Packet" not in binding
    body=lib.apply(raw,binding)
    assert "State arg1" in body.text and "case State::Running:" in body.text
    assert "case 5:" in body.text and "case 1:" in body.text
    assert body.line_to_row[body.row_to_line[6]]==6


def test_persistence_and_width(tmp_path):
    raw=source("""struct Record_1 {
    uint32_t field_0;
    uint32_t field_4;
};
int f(struct Record_1 *arg1) {
    return arg1->field_4 + arg1->field_0;
}""")
    store=AnnotationStore("tmp",tmp_path)
    binding=lib.parse(lib.EXAMPLE)["Packet"].snapshot("Record_1")
    store.structures[42]={"shared":binding}
    store.save()
    again=AnnotationStore("tmp",tmp_path)
    again.load()
    code=layouts.apply(raw,again.structures[42])
    assert "class Packet : public Header" in code.text
    assert "arg1->payload.raw" in code.text
    assert code.line_to_row[code.text.splitlines().index("    Payload payload;")]==2
    assert len(code.line_to_row)==len(code.text.splitlines())
    incompatible=source(raw.text.replace("uint32_t","uint16_t"))
    with pytest.raises(ValueError):lib.apply(incompatible,binding)
    assert layouts.apply(incompatible,again.structures[42]).text==incompatible.text


@pytest.mark.parametrize("bad",["class A : A\n0 uint32_t x","enum A uint8_t\nBig = 256",
    "enum A uint8_t\nNeg = -1","union A\nuint32_t arg1","struct A\n1 int16_t x",
    "struct A\n0 int64_t x\n4 int32_t y","union A\nuint32_t x\nuint8_t x",
    "struct A\n0 int16_t x\nclass B : A\n0 uint8_t y","struct A\n0 int8_t x\nclass B : A\n1 int8_t x",
    "enum T int8_t\nX = 0\nY = 0","union Data\nint8_t a\nstruct T\n0 Data b.c",pytest.param("x"*33000,id="oversize")])
def test_bad_types(bad):
    with pytest.raises(ValueError):lib.parse(bad)
    assert not layouts.valid("shared","Record_1 A\n"+bad)

