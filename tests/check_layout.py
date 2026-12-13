"""Run against both MSVC builds of layout.c after compiling the fixtures."""
from pathlib import Path
from erevos.pe import PEImage
from erevos.analysis import Decoder
from erevos.decompile import decompile

for arch in ("x64", "x86"):
    image = PEImage.open(Path("build") / f"layout-{arch}.dll")
    decoder = Decoder(image)
    decoder.index()
    sources = {}
    for address, name in image.exports.items():
        rows = decoder.listing(address)
        src = decompile(rows, arch, name, image)
        assert len(src.row_to_line) == len(rows)
        assert len(src.line_to_row) == len(src.text.splitlines())
        assert all(0 <= i < len(rows) for i in src.line_to_row)
        assert all(0 <= n < len(src.line_to_row) for n in src.row_to_line)
        sources[name] = src.text
    for part in ("uint32_t field_0", "int16_t field_4", "uint8_t field_6", "uint32_t field_8",
                 "uint8_t pad_7[1]", "uint32_t evaluate", "arg2[arg3]", "arg1->field_4"):
        assert part in sources["evaluate"], (arch, part)
    for num in range(1,6):
        assert f"arg{num}" in sources["five"]
    choice = sources["choice"]
    assert choice.count("case ") == 6 and "default:" in choice
    assert "goto" not in choice and 'asm(' not in choice
    assert choice.count("return ") == 7
    print(arch, "layout, array, five parameters, six cases + default verified")

