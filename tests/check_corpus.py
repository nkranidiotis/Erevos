"""Offline matrix of small benign shared libraries. No generated code is run."""
import json, csv, subprocess, tempfile, time, sys
from pathlib import Path
from erevos.workspace import _analyze
from erevos.decompile import decompile

zig=Path("build/compiler/ziglang/zig.exe").resolve()
with tempfile.TemporaryDirectory() as tmp,open(sys.argv[1],"w",newline="") as stream:
    root=Path(tmp)
    source=root/"math.c"
    source.write_text(Path("tests/portable.c").read_text()+"\n"+"\n".join(
        f"""__attribute__((visibility("default"),noinline)) unsigned calc_{k}(unsigned a, unsigned b) {{
        unsigned v=a*{k+1}u+b;
        for(unsigned i=0;i<{k+2}u;i++) v=(v^i)+b;
        return v > {k*3}u ? v : b;
        }}""" for k in range(10)))
    # Include scalar expressions, signed loads, calls, array loops and switches.
    with source.open("a") as out:
        for i in range(16):
            expr=("a ^ (b + %du)","(a + %du) - b","(a & %du) | b","(a - %du) ^ b")[i%4]%(i+7)
            out.write(f"\n__attribute__((noinline)) unsigned mix_{i}(unsigned a,unsigned b) {{return {expr};}}\n")
            body=(
                f"return (int)(signed char)p[{i}] + p[{i+2}];",
                f"return mix_{i}(p[0],n) + p[1];",
                f"unsigned sum=0; for(unsigned j=0;j<n && j<{i+1};j++) sum+=p[j]; return sum;",
                f"switch(n) {{case 0:return p[0]; case 2:return p[2]; case {i+5}:return p[1]; default:return -1;}}"
            )[i%4]
            out.write(f"__attribute__((noinline)) int shape_{i}(const int *p,unsigned n) {{{body}}}\n")
    writer=csv.writer(stream)
    writer.writerow(["target","optimization","open_ms","name","instructions","lines","asm_fallbacks","gotos"])
    total=0
    details={}
    for target in ("x86_64-linux-gnu","x86-linux-gnu","aarch64-linux-gnu","thumb-linux-gnu","aarch64-macos-none","x86_64-macos-none"):
        for opt in ("0","1","2","s"):
            path=root/(target+opt+(".dylib" if "macos" in target else ".so"))
            subprocess.run([zig,"cc","-target",target,"-nostdlib","-shared","-fPIC","-O"+opt,
                            "-fno-stack-protector",source,"-o",path],check=True,timeout=60,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
            t=time.perf_counter()
            im,d,*_=_analyze(path)
            elapsed=round((time.perf_counter()-t)*1000,3)
            count=0
            for va,name in im.exports.items():
                if not name.lstrip("_").startswith(("calc_","mix_","shape_","sum_point","add_numbers","description")):continue
                rows=d.listing(va)
                src=decompile(rows,im.arch,name,im)
                if name.lstrip("_")=="sum_point" and opt=="1" and target in ("thumb-linux-gnu","aarch64-linux-gnu"):
                    assert "arg1->field_0" in src.text and "arg1->field_4" in src.text,src.text
                assert rows and len(src.row_to_line)==len(rows)
                assert len(src.line_to_row)==len(src.text.splitlines())
                assert all(0<=i<len(rows) for i in src.line_to_row)
                assert all(0<=i<len(src.line_to_row) for i in src.row_to_line)
                writer.writerow([target,opt,elapsed,name,len(rows),len(src.line_to_row),src.text.count("asm("),src.text.count("goto ")])
                details[target+" "+opt+" "+name]=src.text
                count+=1
            assert count==45,(target,opt,count)
            total+=count
        print(target,total,flush=True)
    Path(sys.argv[1]).with_suffix(".json").write_text(json.dumps(details),encoding="utf8")

