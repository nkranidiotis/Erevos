"""Revocable desktop session. One local capability per approval, no general filesystem API."""
from functools import partial
import hashlib
import json
from pathlib import Path
import secrets
import tempfile
from PyQt6.QtCore import QTimer
from PyQt6.QtNetwork import QTcpServer,QHostAddress
from PyQt6.QtWidgets import (QDialog,QVBoxLayout,QHBoxLayout,QPlainTextEdit,QComboBox,
                             QFileDialog,QApplication)
from . import agent_tasks as ops, project
from .local_ai import command,snapshot
from .research_panel import button,text
from .research import scan_source
from .tasks import Jobs
from .explain import explain


class Researcher(QDialog):
    def __init__(self,desktop):
        super().__init__(desktop)
        self.desktop=desktop
        self.setWindowTitle("EREVOS   /   Researcher session")
        self.resize(820,610)
        self.server=QTcpServer(self)
        self.server.newConnection.connect(self.accept_connections)
        self.jobs=Jobs(self)
        self.secret=None
        self.files=[]
        self.sockets=set()
        self.expire=QTimer(self)
        self.expire.setSingleShot(True)
        self.expire.timeout.connect(self.stop)
        layout=QVBoxLayout(self)
        label=text("External researcher   /   Static analysis")
        label.setStyleSheet("font-size:17px;font-weight:600;color:#82dfc4")
        layout.addWidget(label)
        notice=text("Only approve files you may share. The client can read names, strings, metadata and code, navigate tabs, run rules and write new reports. Cloud clients may transmit these results. No sample execution. Closing this window revokes access.")
        notice.setWordWrap(True)
        layout.addWidget(notice)
        row=QHBoxLayout()
        self.pick=button("Choose samples and rules…",self.choose)
        self.start_button=button("Start in output folder…",self.begin)
        self.stop_button=button("Stop session",self.stop)
        for b in (self.pick,self.start_button,self.stop_button):
            b.setAutoDefault(False)
            row.addWidget(b)
        layout.addLayout(row)
        self.status=text("Inactive · select up to 100 files, including optional .yar or .yara files")
        layout.addWidget(self.status)
        self.log=QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(400)
        layout.addWidget(self.log)
        bottom=QHBoxLayout()
        self.client=QComboBox()
        self.client.addItems(["OpenCode","Claude Code","ChatGPT"])
        self.client.currentTextChanged.connect(self.render)
        bottom.addWidget(self.client)
        self.copy=button("Copy PowerShell command",lambda:QApplication.clipboard().setText(self.output.toPlainText()))
        bottom.addWidget(self.copy)
        self.cancel=button("Cancel batch",self.cancel_queue)
        bottom.addWidget(self.cancel)
        layout.addLayout(bottom)
        self.output=QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMaximumHeight(105)
        layout.addWidget(self.output)
        self.render()

    def choose(self):
        files,_=QFileDialog.getOpenFileNames(self,"Approve individual files","","All files (*)")
        if files:
            self.files=[Path(x) for x in files] if len(files)<=100 else []
            self.log.setPlainText("\n".join(map(str,self.files)) or "Select at most 100 files.")
            self.render()

    def begin(self):
        path=QFileDialog.getExistingDirectory(self,"Choose parent for a new report folder")
        if path:
            try:
                self.start(Path(path))
            except (OSError,ValueError) as exc:
                self.stop()
                self.log.appendPlainText(str(exc))

    def start(self,parent):
        if self.secret or self.jobs.jobs or not 1<=len(self.files)<=100:
            raise ValueError("Check file selection or wait for the active job.")
        self.samples,self.rules,self.opened,self.scans={},{},{},{}
        self.results,self.queue,self.running,self.index=[],[],False,None
        for path in self.files:
            stamp=ops.fingerprint(path)
            if path.suffix.lower() in (".yar",".yara"):
                if stamp[2]>256*1024:
                    raise ValueError("Rule exceeds 256 KiB.")
                self.rules[f"r{len(self.rules)+1}"]=(path.name,path.read_text(encoding="utf-8-sig"))
            elif path.suffix.lower()==".erevos":
                raise ValueError("Choose individual samples, not project files.")
            else:
                self.samples[f"s{len(self.samples)+1}"]=(path,stamp)
        if not self.samples:
            raise ValueError("Approve at least one sample.")
        self.folder=parent/("EREVOS-"+secrets.token_hex(5))
        self.folder.mkdir()
        if not self.server.listen(QHostAddress.SpecialAddress.LocalHost,0):
            raise OSError("Could not open private session.")
        self.secret=secrets.token_urlsafe(32)
        self.session_file=Path(tempfile.gettempdir())/(secrets.token_hex(16)+".erevos-session.json")
        raw=json.dumps(dict(port=self.server.serverPort(),secret=self.secret)).encode()
        with self.session_file.open("xb") as file:
            file.write(raw)
        self.digest=hashlib.sha256(raw).hexdigest()
        self.expire.start(60*60*1000)
        self.status.setText(f"Active · {len(self.samples)} samples · {len(self.rules)} rules · expires in 60 minutes")
        self.log.appendPlainText("Output · "+str(self.folder))
        self.render()

    def render(self,*_):
        active=bool(self.secret)
        self.pick.setEnabled(not active)
        self.start_button.setEnabled(bool(self.files) and not active and not self.jobs.jobs)
        self.stop_button.setEnabled(active)
        self.copy.setEnabled(active)
        self.cancel.setEnabled(active and self.running)
        self.output.setPlainText(command(self.session_file,self.digest,self.client.currentText())+" --live" if active else
            "Connect an external agent after reviewing the selected files. No model runs in EREVOS.")

    def done(self,result):
        self.stop()
        super().done(result)

    def stop(self):
        self.expire.stop()
        self.server.close()
        for con in tuple(self.sockets):
            con.abort()
        if self.secret:
            self.secret=None
            self.queue.clear()
            try:
                self.session_file.unlink(missing_ok=True)
            except OSError:
                self.log.appendPlainText("Expired session file could not be removed.")
        self.status.setText("Inactive · current local work may finish")
        self.render()

    def accept_connections(self):
        while self.server.hasPendingConnections():
            con=self.server.nextPendingConnection()
            if len(self.sockets)>=12:
                con.abort()
                con.deleteLater()
                continue
            self.sockets.add(con)
            con.setReadBufferSize(16386)
            con.readyRead.connect(partial(self.receive,con))
            con.disconnected.connect(lambda con=con:self.sockets.discard(con))
            con.disconnected.connect(con.deleteLater)
            timer=QTimer(con)
            timer.setSingleShot(True)
            timer.timeout.connect(con.abort)
            timer.start(5000)

    def receive(self,con):
        if not con.canReadLine():
            return
        try:
            msg=json.loads(bytes(con.readLine(16386)))
            if not self.secret or not secrets.compare_digest(msg["secret"],self.secret):
                con.abort()
                return
            action=msg["action"]
            args=msg["args"]
            if not isinstance(action,str) or not isinstance(args,dict):
                raise ValueError()
            result=self.dispatch(action,**args)
            if action!="batch_status":
                self.log.appendPlainText(action+" · "+str(args.get("sample",""))[:12]+"  "+result.get("file",""))
            raw=json.dumps(result).encode()
            if len(raw)>500000:
                raise ValueError("Response too large.")
        except Exception as exc:
            reason=str(exc) if type(exc)==ValueError else "Invalid request or unavailable file."
            raw=json.dumps(dict(error=reason[:180])).encode()
        con.write(raw+b"\n")
        con.disconnectFromHost()

    def ready(self,key):
        row=self.opened.get(key)
        if not row:
            raise ValueError("Use open_sample first.")
        w,generation=row
        if w not in self.desktop.windows() or w.load_generation!=generation:
            raise ValueError("Tab closed or replaced. Reopen this sample.")
        if w.jobs.loading:
            return None
        if not w.image or Path(w.file_path)!=ops.check(self.samples[key]):
            raise ValueError("Sample unavailable.")
        return w

    def dispatch(self,action,sample="",rule="",address="",offset=0,format="html",assessment="",
                 name="",literals=None,other="",query="",category="strings",samples=None):
        if not self.secret:
            raise ValueError("Inactive session.")
        if action=="list_workspace":
            return dict(samples={k:v[0].name for k,v in self.samples.items()},rules={k:v[0] for k,v in self.rules.items()})
        if action=="create_yara":
            if len(self.rules)>=128:
                raise ValueError("Rule limit reached.")
            source=ops.make_rule(name,literals)
            filename=ops.save(self.folder,"rule","yar",source)
            key=f"r{len(self.rules)+1}"
            self.rules[key]=(filename,source)
            return dict(rule=key,file=filename,source=source)
        if action=="start_batch":
            if self.running or format not in ("html","json") or (rule and rule not in self.rules):
                raise ValueError("Check active batch, format and rule ID.")
            keys=list(self.samples) if samples is None else list(dict.fromkeys(samples))
            if not keys or not all(k in self.samples for k in keys):
                raise ValueError("Choose approved sample IDs.")
            self.queue,self.results,self.running,self.index=keys.copy(),[],True,None
            self.fmt,self.rule=format,self.rules.get(rule)
            self.next_item()
            return dict(queued=len(keys))
        if action in ("batch_status","cancel_batch"):
            if action=="cancel_batch":
                self.cancel_queue()
            return dict(running=self.running,pending=len(self.queue),index=self.index,
                        total=len(self.results),results=self.results[offset:offset+30])
        if sample not in self.samples or not isinstance(offset,int) or offset<0:
            raise ValueError("Unknown ID or invalid offset.")
        if action=="open_sample":
            path=ops.check(self.samples[sample])
            h=self.desktop
            if sample in self.opened and self.opened[sample][0] in h.windows():
                w=self.ready(sample)
                if w:
                    h.tabs.setCurrentWidget(w)
                return dict(status="ready" if w else "loading")
            if h.tabs.count()>=project.MAX_TABS:
                raise ValueError("Tab limit. Use start_batch for larger sets.")
            h.add(path)
            h.dirty()
            w=h.tabs.currentWidget()
            self.opened[sample]=(w,w.load_generation)
            return dict(status="loading")
        w=self.ready(sample)
        if not w:
            return dict(status="loading")
        if action=="analyze_sample":
            return dict(status="ready",summary=snapshot(w),scan=self.scans.get(sample),
                        functions=len(w.decoder.starts) if w.decoder else 0)
        if not w.decoder:
            raise ValueError("Native view required. Use batch reports for packages.")
        d=w.decoder
        if action=="list_functions":
            return dict(total=len(d.starts),functions=[dict(va=hex(a),name=d.names[a][:200]) for a in d.starts[offset:offset+100]])
        if action=="inspect_evidence":
            if category=="strings":
                rows=((va,s) for va,s in d.strings.items())
            elif category=="imports":
                rows=((va,s.symbol) for va,s in w.image.imports.items())
            elif category=="indicators":
                rows=((s.offset,s.value) for s in w.image.triage["rows"])
            else:
                raise ValueError("Use strings, imports or indicators.")
            from itertools import islice
            hits=(dict(location=hex(va),value=s[:400]) for va,s in rows if query.casefold() in s.casefold())
            return dict(space="file" if category=="indicators" else "va",hits=list(islice(hits,offset,offset+50)))
        if action=="compare_samples":
            b=self.ready(other)
            if b and b.decoder:
                return ops.compare(w,b)
            raise ValueError("Open two native samples first.")
        if action=="disassemble":
            va=int(address,16)
            if va not in d.names or not d.is_code(va):
                raise ValueError("Choose an indexed function VA.")
            self.desktop.tabs.setCurrentWidget(w)
            w.go(va)
            if w.focus!=va:
                raise ValueError("Function is unavailable.")
            return dict(total=len(w.model.rows),rows=[(hex(r.va),r.text[:300]) for r in w.model.rows[offset:offset+64]],
                        pseudocode=w.source.text[:12000],purpose=explain(d,va,w.model.rows,w.source)["purpose"][:1500])
        if action=="scan_yara":
            if rule not in self.rules or self.scans.get(sample,{}).get("state")=="scanning":
                raise ValueError("Choose a rule or wait for the current scan.")
            image=w.image
            token=self.secret
            self.scans[sample]=dict(state="scanning",rule=rule)
            def scanned(result,error):
                if token==self.secret and w.image is image:
                    self.scans[sample]=dict(state="failed" if error else "done",rule=rule,result=ops.rule_data(result))
                    if result:
                        w._rules_loaded(image,result,"")
            w.jobs.start(partial(scan_source,image,*self.rules[rule]),scanned)
            return dict(status="scanning")
        if action=="export_report":
            if self.scans.get(sample,{}).get("state")=="scanning":
                raise ValueError("Wait for scan completion.")
            report=dict(file=w.image.name,sha256=w.image.sha256,format=w.image.format,architecture=w.image.arch,
                        overview=w.research.assessment.summary,warnings=w.research.assessment.limits,
                        selected_yara=ops.rule_data(w.research.rule_result),assessment=assessment[:4000],
                        total_functions=len(d.starts),functions=[])
            if w.focus is not None and w.model.rows:
                report["functions"].append(dict(explain(d,w.focus,w.model.rows,w.source),code=w.source.text))
            return dict(file=ops.write_report(self.folder,sample,report,format))
        raise ValueError("Unknown operation.")

    def cancel_queue(self):
        self.queue.clear()
        self.log.appendPlainText("Queue cleared. The current item may finish.")

    def next_item(self):
        if not self.secret or not self.queue:
            self.running=False
            try:
                self.index=ops.save(self.folder,"index","json",json.dumps(self.results,indent=2))
                self.log.appendPlainText("Index · "+self.index)
            except OSError:
                self.log.appendPlainText("Could not write index.")
            self.render()
            return
        key=self.queue.pop(0)
        self.render()
        def finished(result,error):
            self.results.append(result or dict(sample=key,status="failed",reason="Unsupported, changed or unreadable input"))
            self.log.appendPlainText(f"{key} · {self.samples[key][0].name} · {self.results[-1]['status']} · {len(self.queue)} remaining")
            self.next_item()
        self.jobs.start(partial(ops.batch_item,self.folder,key,self.samples[key],self.rule,self.fmt),finished)
