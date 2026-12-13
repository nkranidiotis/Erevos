"""Build a test-only DLL with no entry point. Inspect metadata only."""
import os,subprocess
from pathlib import Path
from erevos.workspace import _analyze

vc=max(Path(os.environ["ProgramFiles"]).glob("Microsoft Visual Studio/*/*/VC/Tools/MSVC/*"))
tools=vc/"bin/Hostx64/x64"
flags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS
subprocess.run([tools/"cl.exe","/nologo","/c","/O2","/GR","/GS-","/Fobuild/classes.obj","tests/classes.cpp"],
               check=True,creationflags=flags,timeout=60)
subprocess.run([tools/"link.exe","/nologo","/dll","/noentry","/nodefaultlib","/out:build/classes.dll",
                "build/classes.obj",vc/"lib/x64/msvcrt.lib",vc/"lib/x64/vcruntime.lib",max(Path(os.environ["ProgramFiles(x86)"]).glob("Windows Kits/10/Lib/*/ucrt/x64/ucrt.lib"))],check=True,creationflags=flags,timeout=60)
image,*_=_analyze("build/classes.dll")

info=next(c for c in image.classes if c.name=="Combined")
assert [(b.name,b.parent,b.depth) for b in info.bases]==[("Middle","Combined",1),("Basic","Middle",2),("Other","Combined",1)]
assert [b.offset for b in info.bases]==[0,0,8]
assert sorted(t[2] for t in info.tables)==[0,8]
from erevos.classes import recover
original=image.data
for va in (info.hierarchy+8,info.hierarchy+12,info.bases[0].descriptor+4,info.bases[1].descriptor):
    pos=image.offset(va)
    image.data=original[:pos]+bytes([255])*4+original[pos+4:]
    assert not any(c.name=="Combined" for c in recover(image))
image.data=original
print("PASS MSVC multiple inheritance, transitive base and two vtables")

