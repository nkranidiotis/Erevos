"""Generate test libraries only and inspect their bytes without loading them."""
from pathlib import Path
import subprocess
from erevos.native import open_native,Native
from erevos.analysis import Decoder
from erevos.decompile import decompile


def compile_fixture(cpu,source,suffix,extra):
    path=Path(f"build/parity-{cpu}.{suffix}")
    subprocess.run(["build/compiler/ziglang/zig.exe","cc","-target",cpu,"-nostdlib","-shared","-fPIC",
                    "-O1","-fno-optimize-sibling-calls","-fno-stack-protector",*extra,source,"-o",path],
                   creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS,check=True,timeout=90)
    image=open_native(path)
    print(cpu,image.notes,image.exports,image.function_starts,[(hex(i.va),i.symbol) for i in image.imports.values()],flush=True)
    return image


im=compile_fixture("arm-linux-gnueabihf","tests/mixed_arm.S","so",[])
d=Decoder(im)
d.index()
for name,mode,width in (("arm_add","ARM32",4),("thumb_add","ARMv7",2),("arm_sub","ARM32",4)):
    va=next(k for k,v in im.exports.items() if v==name)
    rows=d.listing(va)
    assert d.mode_at(va)==mode and len(rows)==2 and len(rows[0].raw)==width and rows[1].flow=="return",(im.arm_modes,rows)
    assert not d.is_code(va+1)
    if name=="arm_add":assert not d.is_code(va+8) and not d.listing(va+8)
    src=decompile(rows,im.arch,name,im)
    assert len(src.row_to_line)==2 and name in src.text
for cpu in ["x86_64","aarch64"]:
    elf=compile_fixture(cpu+"-linux-gnu","tests/parity.c","so",["-fasynchronous-unwind-tables","-Wl,--eh-frame-hdr","-s"])
    mach=compile_fixture(cpu+"-macos-none","tests/parity.c","dylib",["-Wl,-undefined,dynamic_lookup","-s"])
    # Zig may retain local nlist names even with -s. Remove only the local
    # name in memory to make recovery independent of symbol metadata.
    if "_internal_sum" in mach.exports.values():
        mach=Native(mach.data.replace(b"_internal_sum\0",bytes(14)),mach.name)
    for image in (elf,mach):
        d=Decoder(image)
        assert any(va not in image.exports for va in image.function_starts),image.notes
        assert all(va in d.names and d.listing(va) for va in image.function_starts)
        assert any(i.symbol.endswith("external_number") for i in image.imports.values())
        d.index()
        assert any(d.inbound[va] for va,i in image.imports.items() if i.symbol.endswith("external_number")),d.inbound
print("PASS mixed ARM/Thumb/data, stripped ELF and Mach-O metadata on x64 and ARM64")

