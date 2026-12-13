"""Bounded local throughput checks. All inputs are self-built and read as data."""
from pathlib import Path
import tempfile,time,json,sys
from statistics import median
from erevos.workspace import _analyze
from erevos.decompile import decompile

results=[]
inputs=["engine.dll","aarch64.dll","thumb.dll","layout-x64.dll","layout-x86.dll","before.dll","after.dll",
        "x86.so","x86_64.so","thumb.so","aarch64.so","aarch64.dylib","x86_64.dylib","arm.so","fixture/Example.dll"]
with tempfile.TemporaryDirectory() as tmp:
    big=Path(tmp)/"large.dll"
    with big.open("wb") as stream:
        stream.write(Path("build/engine.dll").read_bytes())
        stream.truncate(32*1024*1024)
    for path in [Path("build")/p for p in inputs]+[big]:
        start=time.perf_counter()
        im,d,*rest=_analyze(path)
        elapsed=time.perf_counter()-start
        sample=sorted(d.starts)[:24]
        times=[]
        for _ in range(5):
            tick=time.perf_counter()
            listing=[d.listing(va) for va in sample]
            times.append(time.perf_counter()-tick)
        for va,rows in zip(sample,listing):
            src=decompile(rows,im.arch,d.names[va],im)
            assert len(src.row_to_line)==len(rows)
            assert len(src.line_to_row)==len(src.text.splitlines())
        results.append(dict(file=path.name,size=len(im.data),arch=im.arch,format=im.format,functions=len(d.starts),
                            open_ms=round(elapsed*1000,2),listings=len(sample),repeat_ms=round(median(times)*1000,3)))
        print(results[-1],flush=True)
Path(sys.argv[1]).write_text(json.dumps(results,indent=2))

