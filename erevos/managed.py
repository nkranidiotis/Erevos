"""Local read-only language backends, launched on explicit request."""
from pathlib import Path
import os, re, sys, subprocess, tempfile, hashlib, zipfile, io
from .native import Native
from .fileio import read_bounded
from .apk import Package, MIB, require, dex


def engine_root():
    if getattr(sys,"frozen",False):
        return Path(sys.executable).parent/"engines"
    return Path(__file__).resolve().parents[1]/"build"/"engines"


def original(path,digest):
    data=read_bounded(path,256*MIB,"Package exceeds 256 MiB")
    require(hashlib.sha256(data).hexdigest()==digest,
            "The original package changed. Reopen it before analysis.")
    return data


def dex_file(path):
    data=read_bounded(path,48*MIB,"Standalone DEX exceeds 48 MiB")
    name=Path(path).name
    rows,warnings=[],[]
    dex(data,name,rows,warnings)
    return Package(name,hashlib.sha256(data).hexdigest(),name,rows,warnings)


def member(path,name,digest=None):
    if digest:
        content=original(path,digest)
    else:
        content=read_bounded(path,256*MIB,"Package exceeds 256 MiB")
    require(re.fullmatch(r"lib/[^/\\]+/[^/\\]+\.so",name),"Select an Android library")
    with zipfile.ZipFile(io.BytesIO(content)) as z:
        info=z.getinfo(name)
        require(info.file_size<=64*MIB and info.compress_type in (0,8),"Unsupported library or size above 64 MiB")
        data=z.read(info)
    require(data.startswith(b"\x7fELF"),"Selected library is not ELF")
    image=Native(data,name)
    image.container_sha=hashlib.sha256(content).hexdigest()
    return image


def run(cmd,cwd):
    env=os.environ.copy()
    for key in ("JAVA_TOOL_OPTIONS","_JAVA_OPTIONS","JDK_JAVA_OPTIONS","DOTNET_STARTUP_HOOKS",
                "DOTNET_ADDITIONAL_DEPS","CORECLR_ENABLE_PROFILING"):
        env.pop(key,None)
    env["DOTNET_GCHeapHardLimit"]="30000000"
    env["DOTNET_EnableDiagnostics"]="0"
    try:
        job=subprocess.run(cmd,cwd=cwd,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE,timeout=45,creationflags=subprocess.CREATE_NO_WINDOW)
    except subprocess.TimeoutExpired as e:
        raise ValueError("Decompiler stopped after 45 seconds. Select a smaller module.") from e
    code=job.stdout.decode("utf8","replace")
    if job.returncode or not code.strip():
        raise ValueError("No source recovered. "+job.stderr.decode("utf8","replace")[:320])
    return code.replace("\r\n","\n").replace("\r","\n")


def source(image,path,unit=""):
    engines=engine_root()
    with tempfile.TemporaryDirectory(prefix="Erevos-") as tmp:
        if not isinstance(image,Package):
            helper=engines/"net"/"Erevos.Reader.exe"
            require(helper.is_file(),"C# engine missing from this build")
            target=Path(tmp)/"input.dll"
            target.write_bytes(image.data)
            return run([helper,target],tmp)
        data=original(path,image.sha256)
        if Path(path).suffix.lower()==".apk":
            require(re.fullmatch(r"classes[0-9]*\.dex",unit),"Select a DEX module")
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                m=z.getinfo(unit)
                require(m.file_size<=48*MIB and m.compress_type in (0,8))
                data=z.read(m)
        require(len(data)<=48*MIB and data.startswith(b"dex\n"),"Unsupported DEX")
        folders=[Path(d.strip('"')) for d in os.environ.get("PATH","").split(os.pathsep) if d]
        java=next((d/"java.exe" for d in folders if d.is_absolute() and (d/"java.exe").is_file()),None)
        require(java and Path(java).is_absolute(),"Java 17+ is needed for DEX reconstruction")
        require((engines/"dex"/"ErevosDex.jar").is_file(),"DEX engine missing from this build")
        target=Path(tmp)/"classes.dex"
        target.write_bytes(data)
        code=run([java,"-Xmx768m","-Dfile.encoding=UTF-8","-Dstdout.encoding=UTF-8",
                  "-cp",str(engines/"dex"/"*"),"ErevosDex",target],tmp)
        return code.replace(str(target),"classes.dex")

