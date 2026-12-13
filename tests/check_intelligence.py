"""Synthetic, inert offline inputs. Never load or execute any library."""
import json,subprocess,tempfile,time
from pathlib import Path
from PyQt6.QtWidgets import QApplication
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from erevos import workspace,project,plugins,research,triage
from erevos.report import export_report
from erevos.studio import Desktop
from erevos.package_ui import report

app=QApplication([])
assert app.platformName()=="offscreen"
app.setApplicationName("ErevosIntelligenceTest")


def host(paths):
    h=Desktop(root/"last.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.resize(1500,950)
    h.show()
    h.start(paths)
    start=time.monotonic()
    while any(w.jobs.jobs for w in h.windows()):
        assert time.monotonic()-start<50
        QTest.qWait(20)
    QTest.qWait(100)
    return h


with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
    c=root/"example.c"
    c.write_text('extern void *fopen(const char *, const char *);\n'
                 'void *read_note(void) { return fopen("notes.txt","r"); }\n'
                 'const char *docs(void) {return "https://docs.example.invalid/help";}\n'
                 'const char *label(void) {return "https://other.invalid/<tag>";}\n')
    path=root/"docs.so"
    subprocess.run(["build/compiler/ziglang/zig.exe","cc","-target","x86_64-linux-gnu","-O1",
        "-nostdlib","-fno-optimize-sibling-calls","-shared","-fPIC",c,"-o",path],
        creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS,check=True,timeout=90)
    original=path.read_bytes()
    h=host([path,"build/FieldNotes.apk"])
    w,a=h.windows()
    h.tabs.setCurrentWidget(a)
    a.intelligence_action.trigger()
    assert a.package_view.mode.currentText()=="Intelligence"
    assert a.package_view.table.topLevelItemCount()>0
    assert json.loads(report(a.image,"json"))["intelligence"]
    assert b"Behavior intelligence" in report(a.image,"html")
    h.tabs.setCurrentWidget(w)
    r=w.research
    assert r.mode.currentText()=="Intelligence"
    assert "notes.txt" in r.assessment.summary,r.assessment
    assert "docs.example" not in r.assessment.summary
    assert len([item for item in r.assessment.leads if item.basis=="Argument"])==1
    w.triage_action.trigger()
    assert r.triage.isVisible()
    w.intelligence_action.trigger()
    assert r.intel.isVisible() and not r.triage.isVisible()
    parent=r.intel.topLevelItem(0)
    r.intel.itemActivated.emit(parent,0)
    assert w.current.va==r.assessment.leads[0].evidence[0].address
    assert any(r.behavior.topLevelItem(i).text(0)=="Argument" for i in range(r.behavior.topLevelItemCount()))
    rule=root/"test.yar"
    rule.write_text('rule Guide {strings: $doc="notes.txt" condition: $doc}')
    r.set_rule_result(research.scan(w.image,[rule]))
    assert not any(e.label=="YARA overlap" for l in r.assessment.leads for e in l.evidence)
    rule.write_text('rule Guide {strings: $doc="docs.example.invalid" condition: $doc}')
    r.set_rule_result(research.scan(w.image,[rule]))
    w.custom_rules=True
    r.query.setText("YARA overlap")
    lead,=[r.intel.topLevelItem(i) for i in range(r.intel.topLevelItemCount()) if not r.intel.topLevelItem(i).isHidden()]
    assert "docs.example" in lead.text(1)
    assert lead.text(0).startswith("String reference")
    assert lead.child(2).text(0)=="Code reference"
    r.intel.itemActivated.emit(lead.child(1),0)
    assert w.address_entry.text()==f"file:{original.index(b'docs.example'):X}"
    triage.export(root/"report.json",r)
    assert json.loads((root/"report.json").read_text(encoding="utf8"))["intelligence"]["summary"]==r.assessment.summary
    export_report(root/"report.html",w.image,w.model.rows,r,w.annotations)
    html=(root/"report.html").read_text(encoding="utf8")
    assert "Behavior intelligence" in html and "YARA overlap" in html and "<tag>" not in html
    query=plugins.read_script("assets/plugins/Behavior intelligence.sql")
    assert plugins.query(plugins.capture(w),query,"notes.txt")["rows"]
    assert h.close()
    h=host([])
    w,a=h.windows()
    assert w.research.mode.currentText()=="Intelligence" and w.research.query.text()=="YARA overlap"
    assert any(e.label=="YARA overlap" for l in w.research.assessment.leads for e in l.evidence)
    assert path.read_bytes()==original and h.close()
print("PASS behavior interpretation, grounded path, unrelated URL, YARA refresh, navigation, Android, SQL, JSON, HTML and restore")

