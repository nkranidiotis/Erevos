"""Compile shared library fixtures only. Compare the generated AST with the math."""
import json,subprocess
from pathlib import Path
from check_values import c_parser,interpret,MASK
from erevos.decompile import decompile
from erevos.workspace import _analyze

types="typedef unsigned int uint32_t; typedef int int32_t; typedef short int16_t; typedef unsigned char uint8_t; typedef _Bool bool;\n"
parser=c_parser.CParser()
out={}
checked=0
for arch in ("x86_64","aarch64"):
    for opt in (0,1):
        path=Path(f"build/nested-{arch}-{opt}.so")
        subprocess.run(["build/compiler/ziglang/zig.exe","cc","-target",arch+"-linux-gnu",
                        "-nostdlib","-shared","-fPIC","-O"+str(opt),"-fno-stack-protector",
                        "tests/nested.c","-o",path],check=True,timeout=60,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        im,d,*_=_analyze(path)
        for va,name in im.exports.items():
            rows=d.listing(va)
            s=decompile(rows,im.arch,name,im)
            assert len(s.row_to_line)==len(rows)
            assert len(s.text.splitlines())==len(s.line_to_row)
            assert all(0<=idx<len(rows) for idx in s.line_to_row)
            assert all(0<=idx<len(s.line_to_row) for idx in s.row_to_line)
            key=f"{arch}-{opt}-{name}"
            out[key]=s.text
            if not opt and name=="grid":
                assert s.text.count("while (")==2 and "&&" in s.text and "v_index_2" in s.text
                cases=[(a,b,sum(i+j for i in range(a) for j in range(b) if i<3 and j!=2)) for a in range(12) for b in range(12)]
            elif (not opt and name=="adjusted") or name=="choose_value":
                if name=="choose_value" and not opt:assert "||" in s.text
                elif name=="adjusted":assert "local_" not in s.text and "if (" not in s.text
                cases=[(a,b,(a+b if name=="adjusted" or a>3 or b<2 else a^b)&MASK)
                       for a in (*range(8),MASK,2**31) for b in (*range(8),MASK,2**31)]
            elif opt and name=="positive":
                assert "bool positive(int32_t arg1)" in s.text
                cases=[(a,0,int(a>0)) for a in (-2**31,-1,0,1,2**31-1)]
            elif opt and name in ("sample_byte","sample_signed"):
                array=[0,127,128,255] if name=="sample_byte" else [-32768,-1,0,32767]
                assert ("const uint8_t *arg1" if name=="sample_byte" else "const int16_t *arg1") in s.text
                cases=[(array,i,value) for i,value in enumerate(array)]
            else:continue
            assert "goto" not in s.text and "asm(" not in s.text
            tree=parser.parse(types+s.text).ext[-1].body
            for a,b,expected in cases:
                actual=interpret(tree,a,b)
                assert actual==expected,(key,a,b,actual,expected,s.text)
                checked+=1
assert checked==914
Path("build/nested-current.json").write_text(json.dumps(out))
print("PASS",checked,"nested control, signed and unsigned reads, predicates and joins")

