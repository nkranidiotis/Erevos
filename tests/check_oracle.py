"""Independent, fixed-width arithmetic oracle. Never execute the input bytes."""
import json
from pathlib import Path
import random
from pycparser import c_parser
from test_core import _source64
from check_values import interpret

mask=(1<<32)-1
rng=random.Random(631904)
values=[0,1,2,127,128,255,1<<31,(1<<31)-1,mask-1,mask]
points=[(a,b) for a in values for b in values]+[(rng.getrandbits(32),rng.getrandbits(32)) for _ in range(156)]
families=[
    ("xor_add","89c8 31d0 83c0",lambda a,b,n:(a^b)+n),
    ("difference_xor","89c8 29d0 83f0",lambda a,b,n:(a-b)^n),
    ("sum_mask","89c8 01d0 83e0",lambda a,b,n:(a+b)&n),
    ("union_sub","89c8 09d0 83e8",lambda a,b,n:(a|b)-n),
    ("intersection_or","89c8 21d0 83c8",lambda a,b,n:(a&b)|n)]
parser=c_parser.CParser()
results=[]
for name,body,reference in families:
    for n in (3,7,13,25,31,53,79,127):
        src=_source64(body+f"{n:02x} c3")
        row=dict(family=name,constant=n,passed=0,total=len(points))
        results.append(row)
        try:
            tree=parser.parse("typedef unsigned int uint32_t;\n"+src.text).ext[-1].body
            for a,b in points:
                expected=reference(a,b,n)&mask
                actual=interpret(tree,a,b)
                if expected==actual:
                    row["passed"]+=1
                else:
                    row.setdefault("mismatch",[a,b,expected,actual])
        except Exception as exc:
            row["error"]=str(exc)
passed=sum(r["passed"] for r in results)
total=sum(r["total"] for r in results)
Path("build/oracle.json").write_text(json.dumps(dict(seed=631904,scope="x64 unsigned arithmetic, static C interpretation",passed=passed,total=total,results=results),indent=2))
print(f"Arithmetic oracle {passed}/{total} on {len(results)} functions")
assert total==passed, [r for r in results if r["passed"]!=r["total"]][:2]
