"""Reproducible inert ELF workload. Run using tools/background_tests.py."""
from pathlib import Path
import gc,hashlib,json,subprocess,sys,time,statistics

ROOT=Path("build/stress")
LIB=ROOT/"workload.so"
FLAGS=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS


def fixture():
    ROOT.mkdir(exist_ok=True)
    src=ROOT/"workload.S"
    code=".section .rodata\n.fill 16777216,1,1\n.text\n"
    for i in range(900):
        name=f"math_{i}"
        code+=f".global {name}\n.type {name},@function\n{name}:\nmov %edi,%eax\n"
        for k in range(6):
            code+="add $%d,%%eax\nxor %%esi,%%eax\nrol $3,%%eax\n"%(k+i)
        code+=f"ret\n.size {name},.-{name}\n"
    if LIB.exists() and src.exists() and src.read_text()==code:return
    src.write_text(code)
    subprocess.run(["build/compiler/ziglang/zig.exe","cc","-target","x86_64-linux-gnu","-shared","-nostdlib",
                    "-fPIC",src,"-o",LIB],creationflags=FLAGS,check=True,timeout=90)


def once():
    import psutil
    from erevos.workspace import _analyze
    proc=psutil.Process()
    gc.collect()
    start=time.perf_counter()
    cpu=time.process_time()
    im,d,_,_,_,_,idx=_analyze(LIB)
    elapsed=time.process_time()-cpu
    wall=time.perf_counter()-start
    peak=proc.memory_info().peak_wset
    assert len(idx.entries)==900 and sum(len(p.rows) for p in idx.entries)==18000
    digest=hashlib.sha256()
    for p in idx.entries:
        digest.update(p.normalized.encode())
        for row in p.rows:digest.update(repr(row).encode())
    for hit in im.strings():digest.update(repr(hit).encode())
    print(json.dumps(dict(cpu_s=elapsed,wall_s=wall,peak_MiB=peak/1048576,
                          sha=im.sha256,results=digest.hexdigest())))


def main():
    fixture()
    samples=[]
    for _ in range(3):
        data=subprocess.check_output([sys.executable,"-B",__file__,"once"],creationflags=FLAGS,timeout=100)
        samples.append(json.loads(data))
        print(samples[-1],flush=True)
    assert all((s["sha"],s["results"])==(samples[0]["sha"],samples[0]["results"]) for s in samples)
    medians={k:round(statistics.median(s[k] for s in samples),4) for k in ("cpu_s","wall_s","peak_MiB")}
    report=dict(samples=samples,median=medians)
    before=ROOT/"before.json"
    if before.is_file():
        baseline=json.loads(before.read_text())
        if baseline["samples"][0]["sha"]==samples[0]["sha"]:
            assert baseline["samples"][0]["results"]==samples[0]["results"],"Instruction or string output changed"
            report["baseline"]=baseline["median"]
            report["reduction_pct"]={k:round((1-v/baseline["median"][k])*100,1) for k,v in medians.items()}
    (ROOT/"latest.json").write_text(json.dumps(report,indent=2))
    print("PASS 3 independent processes, 900 functions, 18000 rows, median",medians)


if __name__=="__main__":
    if len(sys.argv)>1:once()
    else:main()

