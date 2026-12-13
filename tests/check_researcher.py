"""Real MCP stdio calls to a temporary offscreen desktop. No model or sample execution."""
from pathlib import Path
import asyncio,json,os,shutil,site,subprocess,sys,tempfile,time
ROOT=Path(__file__).resolve().parents[1]


async def client(path,digest):
    sys.path.insert(0,str(ROOT/"build/mcp-deps"))
    site.addsitedir(str(ROOT/"build/mcp-deps"))
    from mcp import ClientSession,StdioServerParameters
    from mcp.client.stdio import stdio_client
    sys.path.insert(0,str(ROOT/"tests"))
    from check_bridge import clients
    with tempfile.TemporaryDirectory() as isolated:
        clients(Path(isolated),[sys.executable,"-I","-B",str(ROOT/"bridge/server.py"),path,digest,"--live"],13)
    from mcp.client.streamable_http import streamable_http_client
    import socket,httpx
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    server=subprocess.Popen([sys.executable,"-I","-B",str(ROOT/"bridge/server.py"),path,digest,"--live","--http","--port",str(port)],
            stderr=subprocess.PIPE,stdout=subprocess.DEVNULL,text=True,creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        private=next(line.split()[-1] for line in server.stderr if line.startswith("Private target "))
        async with httpx.AsyncClient(trust_env=False) as http:
            for _ in range(50):
                try:
                    await http.get(f"http://127.0.0.1:{port}/")
                    break
                except httpx.ConnectError:
                    await asyncio.sleep(.1)
            async with streamable_http_client(private,http_client=http) as links:
                async with ClientSession(*links[:2]) as session:
                    await session.initialize()
                    assert len((await session.list_tools()).tools)==13
                    inventory=await session.call_tool("list_workspace",{})
                    assert len(inventory.structuredContent["samples"])==30
                    print("PASS private HTTP live connection, 13 tools and 30 approved sample IDs")
    finally:
        server.terminate()
        server.wait(timeout=10)
    params=StdioServerParameters(command=sys.executable,args=["-I","-B",str(ROOT/"bridge/server.py"),path,digest,"--live"])
    async with stdio_client(params) as streams:
        async with ClientSession(*streams) as s:
            await s.initialize()
            assert len((await s.list_tools()).tools)==13
            async def tool(action,**args):
                result=await s.call_tool(action,args)
                assert not result.isError,(action,result.content)
                return result.structuredContent
            async def wait(action,test,**args):
                for _ in range(500):
                    row=await tool(action,**args)
                    if test(row):
                        return row
                    await asyncio.sleep(.075)
                raise AssertionError(action)
            if os.environ.get("EREVOS_RESEARCHER_MODEL_TEST")=="1":
                from bridge.ollama_chat import request,models
                model="qwen2.5:0.5b"
                assert model in models()
                choices=[dict(type="function",function=dict(name=t.name,description=t.description,parameters=t.inputSchema))
                         for t in (await s.list_tools()).tools if t.name in ("list_workspace","list_functions","batch_status")]
                answer=request("chat",dict(model=model,tools=choices,stream=False,keep_alive=0,
                     options=dict(num_gpu=0,num_thread=4,temperature=0,num_predict=120),
                     messages=[dict(role="user",content="Use a tool to list approved samples in the workspace. Do not invent file names.")]))
                calls=answer["message"].get("tool_calls",[])
                if len(calls)==1 and calls[0]["function"]["name"]=="list_workspace" and not calls[0]["function"]["arguments"]:
                    assert len((await tool("list_workspace"))["samples"])==30
                    print("PASS local model selected list_workspace, verified 30 approved IDs")
                else:
                    print("LIMIT local model did not select list_workspace from generic prompt")
                    specific=request("chat",dict(model=model,tools=choices,stream=False,keep_alive=0,
                        options=dict(num_gpu=0,num_thread=4,temperature=0,num_predict=120),
                        messages=[dict(role="system",content="Select exactly one provided tool. Do not invent arguments. Use {} for no arguments."),
                                  dict(role="user",content="Call list_workspace with no arguments.")]))
                    calls=specific["message"].get("tool_calls",[])
                    if len(calls)==1 and calls[0]["function"]["name"]=="list_workspace" and not calls[0]["function"]["arguments"]:
                        assert len((await tool("list_workspace"))["samples"])==30
                        print("PASS local model called list_workspace when explicitly requested")
                    else:
                        print("LIMIT explicit tool selection also failed")
            info=await tool("list_workspace")
            assert len(info["samples"])==30 and len(info["rules"])==1
            assert (await s.call_tool("open_sample",{"sample":"../denied"})).isError
            for key in ("s1","s2"):
                await tool("open_sample",sample=key)
                await wait("analyze_sample",lambda x:x["status"]=="ready",sample=key)
            functions=await tool("list_functions",sample="s1")
            addr=next(x["va"] for x in functions["functions"] if x["name"]=="choice")
            result=await tool("disassemble",sample="s1",address=addr)
            assert result["rows"] and "switch" in result["pseudocode"]
            assert "hits" in await tool("inspect_evidence",sample="s1")
            assert "imports" in await tool("compare_samples",sample="s1",other="s2")
            assert (await s.call_tool("create_yara",dict(name="../x",literals=["test"]))).isError
            rule=await tool("create_yara",name="ExportName",literals=["choice"])
            for rid in ("r1",rule["rule"]):
                await tool("scan_yara",sample="s1",rule=rid)
                row=await wait("analyze_sample",lambda x:x["scan"]["state"]!="scanning",sample="s1")
                assert row["scan"]["result"]["matches"]==1,row["scan"]
            for fmt in ("html","json"):
                out=await tool("export_report",sample="s1",format=fmt,assessment="<script>untrusted</script>")
                assert out["file"].endswith(fmt)
            print("PASS open, inspect, compare, disassembly, rule creation, two scans, HTML and JSON")
            await tool("start_batch",rule=rule["rule"])
            result=await wait("batch_status",lambda x:not x["running"])
            assert len(result["results"])==30 and result["index"]
            assert sum(x["status"]=="done" for x in result["results"])==29,result["results"][:3]
            assert result["results"][4]["status"]=="failed" and result["results"][-1]["status"]=="done"
            print("PASS 30 inputs, 29 static reports plus 1 expected invalid file, continued through last input")
            await tool("start_batch")
            await tool("cancel_batch")
            result=await wait("batch_status",lambda x:not x["running"])
            assert len(result["results"])<30
            print("PASS cancellation")


def desktop():
    from PyQt6.QtWidgets import QApplication,QMessageBox
    from PyQt6.QtTest import QTest
    from PyQt6.QtGui import QFontDatabase
    from unittest.mock import patch
    from erevos import workspace,project
    from erevos.studio import Desktop
    app=QApplication([])
    assert app.platformName()=="offscreen"
    for font in ("segoeui","consola","segoeuib"):
        QFontDatabase.addApplicationFont(str(Path(os.environ["WINDIR"])/"Fonts"/(font+".ttf")))
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
        h=Desktop(root/"test.erevos")
        h.show()
        h.tabs.currentWidget().researcher_action.trigger()
        dialog=h.researcher
        for i in range(30):
            path=root/f"demo-{i}.dll"
            if i==4:
                path.write_bytes(b"bad")
            else:
                shutil.copyfile("build/engine.dll" if i%2 else "build/layout-x64.dll",path)
            dialog.files.append(path)
        rule=root/"test.yar"
        rule.write_text('rule reviewed { strings: $a = "choice" condition: $a }')
        dialog.files.append(rule)
        dialog.start(root)
        file=dialog.session_file
        log=open("build/live-client.log","w")
        proc=subprocess.Popen([sys.executable,"-I","-B","-u",__file__,str(file),dialog.digest],
            stdout=log,stderr=log,creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS)
        deadline=time.monotonic()+95
        while proc.poll() is None:
            if time.monotonic()>deadline:
                proc.kill()
                raise AssertionError("MCP desktop timeout")
            QTest.qWait(15)
        log.close()
        print(Path("build/live-client.log").read_text(errors="replace")[-1700:])
        assert proc.returncode==0
        assert h.tabs.count()==2
        reports=[p.read_text(encoding="utf8") for p in dialog.folder.glob("s1-*.html")]
        assert any("Selected YARA" in report and "&lt;script&gt;" in report for report in reports)
        assert len(list(dialog.folder.glob("index-*.json")))==2
        dialog.output.clear()
        dialog.output.setPlaceholderText("Private connection command hidden in this QA preview")
        dialog.log.verticalScrollBar().setValue(dialog.log.verticalScrollBar().maximum())
        QTest.qWait(50)
        dialog.grab().save("build/qa-researcher.png")
        dialog.stop()
        assert not file.exists() and not dialog.server.isListening()
        with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.Discard):
            assert h.close()
        print("PASS isolated desktop, no extra batch tabs, output escaping and revocation")


if __name__=="__main__":
    if len(sys.argv)>1:
        asyncio.run(client(*sys.argv[1:]))
    else:
        desktop()
