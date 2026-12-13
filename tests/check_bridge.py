"""Separate optional integration checks. Explicit flags for local model or installed clients."""
import argparse,asyncio,hashlib,json,os,shutil,site,socket,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"build"/"mcp-deps"))
site.addsitedir(str(ROOT/"build"/"mcp-deps"))
sys.path.insert(0,str(ROOT))
from bridge.snapshot import FIELDS
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client
import httpx

flags=getattr(subprocess,"CREATE_NO_WINDOW",0)|getattr(subprocess,"BELOW_NORMAL_PRIORITY_CLASS",0)
doc=dict.fromkeys(FIELDS,None)
doc.update(schema="erevos.review.v1",sample_summary={"format":"PE","architecture":"x64"},
           iocs={"counts":{"URL":2},"values":[]},case_notes="synthetic test",
           report="Two URL strings were found. Runtime use is unknown.")
raw=json.dumps(doc).encode()
digest=hashlib.sha256(raw).hexdigest()


async def verify(streams,path):
    async with ClientSession(*streams[:2]) as session:
        await session.initialize()
        tools=(await session.list_tools()).tools
        assert {t.name for t in tools}=={"get_"+k for k in FIELDS}
        for tool in tools:
            assert tool.annotations.readOnlyHint and not tool.inputSchema["properties"]
            result=await session.call_tool(tool.name,{})
            assert not result.isError and result.structuredContent["data"]==doc[tool.name[4:]]
        path.write_text("{}")
        assert (await session.call_tool("get_report",{})).isError
        path.write_bytes(raw)
        assert (await session.call_tool("get_unknown",{})).isError


async def protocols(path,cmd):
    with open(os.devnull,"w") as log:
        async with stdio_client(StdioServerParameters(command=cmd[0],args=cmd[1:]),errlog=log) as streams:
            await verify(streams,path)
    print("PASS stdio, 8 tools, modified export rejected")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    proc=subprocess.Popen([*cmd,"--http","--port",str(port)],creationflags=flags,
                          stderr=subprocess.PIPE,stdout=subprocess.DEVNULL,text=True)
    try:
        line=next((x for x in proc.stderr if x.startswith("Private target ")),"")
        assert line.startswith("Private target "),line
        url=line.split()[-1]
        async with httpx.AsyncClient(trust_env=False) as http:
            for i in range(60):
                try:
                    assert (await http.get(url.split("/mcp/")[0]+"/mcp")).status_code==404
                    break
                except httpx.ConnectError:
                    await asyncio.sleep(.1)
            assert (await http.post(url,headers={"Origin":"https://invalid.example"},json={})).status_code>=400
            async with streamable_http_client(url,http_client=http) as streams:
                await verify(streams,path)
        print("PASS private Streamable HTTP, 8 tools, invalid origin rejected")
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def clients(root,cmd,count=8):
    env={k:v for k,v in os.environ.items() if k.upper() in
         ("SYSTEMROOT","WINDIR","COMSPEC","PATH","PATHEXT","TEMP","TMP","OS","NUMBER_OF_PROCESSORS","PROCESSOR_ARCHITECTURE")}
    for key in ("HOME","USERPROFILE","APPDATA","LOCALAPPDATA","CLAUDE_CONFIG_DIR","XDG_CONFIG_HOME","XDG_CACHE_HOME","XDG_DATA_HOME","XDG_STATE_HOME"):
        folder=root/key
        folder.mkdir(exist_ok=True)
        env[key]=str(folder)
    env.update(CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",OPENCODE_DISABLE_AUTOUPDATE="1",
               OPENCODE_DISABLE_MODELS_FETCH="1",OPENCODE_CONFIG_DIR=str(root/"XDG_CONFIG_HOME"),
               OPENCODE_DISABLE_DEFAULT_PLUGINS="1",NO_COLOR="1")
    for name,args in [("claude.cmd",["add","--transport","stdio","--scope","local","erevos-test","--"]),("opencode.exe",["add","erevos-test","--"])]:
        program=shutil.which(name)
        for group in [[*args,*cmd],(["list","--standalone","--print-logs","--log-level","debug"] if name=="opencode.exe" else ["list"])]:
            r=subprocess.run([program,"mcp",*group],cwd=root,env=env,stdin=subprocess.DEVNULL,
                creationflags=flags,capture_output=True,timeout=45)
            data=(r.stdout+r.stderr).decode("utf8","replace")
            if r.returncode: print(data[:400])
            assert r.returncode==0
            if group[0]=="list":
                if name=="opencode.exe":
                    assert f'message="mcp connected" server=erevos-test tools={count}' in data, "No tool connection"
                    print(f"PASS OpenCode private server connected to {count} tools")
                else:
                    assert "erevos-test" in data and "connected" in data.lower() and "disconnected" not in data.lower()
                    print("PASS Claude Code health check")


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--ollama",action="store_true")
    p.add_argument("--clients",action="store_true")
    a=p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        path=root/"qa.erevos-ai.json"
        path.write_bytes(raw)
        cmd=[sys.executable,"-I","-B",str(ROOT/"bridge/server.py"),str(path),digest]
        if a.ollama:
            result=subprocess.run([*cmd[:3],str(ROOT/"bridge/ollama_chat.py"),*cmd[4:],"--model","qwen2.5:0.5b",
                     "--question","How many URL strings were found? Answer briefly."],capture_output=True,creationflags=flags,timeout=105)
            assert result.returncode==0 and result.stdout,result.stderr
            print("PASS external Ollama response",result.stdout.decode(errors="replace")[:200])
        elif a.clients:
            clients(root,cmd)
        else:
            asyncio.run(protocols(path,cmd))
