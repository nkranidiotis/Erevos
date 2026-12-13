"""Inspect local compiler output without executing libraries."""
import json,subprocess
from pathlib import Path
from erevos.plugins import analyze,query,read_script

results={}
for arch in ("x86_64","aarch64"):
    target=Path(f"build/interflow-{arch}.so")
    subprocess.run(["build/compiler/ziglang/zig.exe","cc","-target",arch+"-linux-gnu","-nostdlib",
                    "-shared","-fPIC","-O1","-fno-optimize-sibling-calls","-fno-stack-protector",
                    "tests/interflow.c","-o",target],check=True,
                   creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0),timeout=60)
    snapshot=analyze(target)
    result=query(snapshot,read_script("assets/plugins/Across functions.sql"))
    results[arch]=result
    print(arch,len(result["rows"]),"bindings",flush=True)
    for name,value in (("example","arg1 +5"),("known","0x2a")):
        if not any(r[1]==name and r[3]=="return" and r[4]==value for r in result["rows"]):
            for p in snapshot.profiles:
                print(p.name,p.bounded,[r.text for r in p.rows][:12])
            raise AssertionError((name,value))
Path("build/interflow-results.json").write_text(json.dumps(results,indent=2),encoding="utf-8")
print("PASS compiler-generated x64 and ARM64 five-call return propagation")

