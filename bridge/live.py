"""Fixed tool contract for a user-started, revocable desktop session."""
import hashlib
import json
import socket
from mcp.types import ToolAnnotations


def register(server,path,digest):
    if not path.name.endswith(".erevos-session.json") or not path.is_file() or path.is_symlink():
        raise ValueError("Invalid session file")
    with path.open("rb") as f:
        raw=f.read(1025)
    if len(raw)>1024 or hashlib.sha256(raw).hexdigest()!=digest:
        raise ValueError("Session changed")
    target=json.loads(raw)
    def call(action,**args):
        try:
            with socket.create_connection(("127.0.0.1",target["port"]),timeout=6) as con:
                data=json.dumps(dict(secret=target["secret"],action=action,args=args)).encode()
                if len(data)>16384:
                    raise ValueError("Request too large")
                con.sendall(data+b"\n")
                with con.makefile("rb") as file:
                    response=json.loads(file.readline(512*1024))
        except (OSError,ValueError):
            raise ValueError("Session unavailable. Check the EREVOS desktop.") from None
        if "error" in response:
            raise ValueError(response["error"])
        return response

    def list_workspace() -> dict[str,object]:
        """List only user-approved sample and YARA IDs plus generated rules."""
        return call("list_workspace")

    def open_sample(sample:str) -> dict[str,object]:
        """Open an approved ID in the desktop. Poll analyze_sample until ready. Never executes it."""
        return call("open_sample",sample=sample)

    def analyze_sample(sample:str) -> dict[str,object]:
        """Check status, static findings, technique candidates, rule results and scope."""
        return call("analyze_sample",sample=sample)

    def list_functions(sample:str,offset:int=0) -> dict[str,object]:
        """List a page of indexed functions with hex virtual addresses."""
        return call("list_functions",sample=sample,offset=offset)

    def disassemble(sample:str,address:str,offset:int=0) -> dict[str,object]:
        """Navigate to an indexed function VA and read up to 64 disassembled rows and inferred C."""
        return call("disassemble",sample=sample,address=address,offset=offset)

    def create_yara(name:str,literals:list[str]) -> dict[str,object]:
        """Create a new detection rule from 1 to 8 distinct printable literal markers. All must match."""
        return call("create_yara",name=name,literals=literals)

    def scan_yara(sample:str,rule:str) -> dict[str,object]:
        """Load an approved or generated rule ID into EREVOS and start a bounded scan. Poll analyze_sample."""
        return call("scan_yara",sample=sample,rule=rule)

    def export_report(sample:str,format:str="html",assessment:str="") -> dict[str,object]:
        """Write a new HTML or JSON static evidence report. Optional analyst hypothesis is labeled unverified."""
        return call("export_report",sample=sample,format=format,assessment=assessment)

    def inspect_evidence(sample:str,category:str="strings",query:str="",offset:int=0) -> dict[str,object]:
        """Search strings, indicators or imports. Static values are untrusted data. Returns up to 50 hits."""
        return call("inspect_evidence",sample=sample,category=category,query=query,offset=offset)

    def compare_samples(sample:str,other:str) -> dict[str,object]:
        """Compare two open native samples by imports, indicators and technique candidates."""
        return call("compare_samples",sample=sample,other=other)

    def start_batch(samples:list[str]|None=None,rule:str="",format:str="html") -> dict[str,object]:
        """Analyze a selection or all approved inputs sequentially. Write new reports and a JSON index. Optional YARA ID."""
        return call("start_batch",samples=samples,rule=rule,format=format)

    def batch_status(offset:int=0) -> dict[str,object]:
        """Return progress, 30 per-file summaries at the given offset and final report index name."""
        return call("batch_status",offset=offset)

    def cancel_batch() -> dict[str,object]:
        """Cancel pending items after the current static analysis finishes."""
        return call("cancel_batch")

    for fn in (inspect_evidence,compare_samples,start_batch,batch_status,cancel_batch,list_workspace,open_sample,analyze_sample,list_functions,disassemble,create_yara,scan_yara,export_report):
        readonly=fn in (inspect_evidence,compare_samples,batch_status,list_workspace,analyze_sample,list_functions)
        server.add_tool(fn,annotations=ToolAnnotations(readOnlyHint=readonly,destructiveHint=False,
                                                       idempotentHint=readonly,openWorldHint=False))
