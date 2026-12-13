"""Static integration on tests/arch.c compiled twice with Zig cc."""
import json, tempfile, time, os
from pathlib import Path
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication,QInputDialog
from unittest.mock import patch
from erevos import workspace,project
from erevos.studio import Desktop
from erevos.report import export_report
from erevos.triage import export

app=QApplication([])
app.setApplicationName("ErevosArchTest")
def wait():
    start=time.monotonic()
    while any(w.jobs.jobs for w in h.windows()):
        assert time.monotonic()-start<30
        QTest.qWait(20)
    QTest.qWait(80)

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
    h=Desktop(root/"last.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.resize(1536,964)
    h.show()
    h.start(["build/aarch64.dll","build/thumb.dll","build/layout-x64.dll","build/layout-x86.dll"])
    wait()
    a,t,x,y=h.windows()
    assert [w.image.arch for w in h.windows()]==["ARM64","ARMv7","x64","x86"]
    for w in (t,a):
        h.tabs.setCurrentWidget(w)
        names={v:k for k,v in w.image.exports.items()}
        va=names["total"]
        assert w.go(va+(w is t))
        assert w.focus==va and w.image.unwind[va]==w.model.rows[-1].va+len(w.model.rows[-1].raw)
        assert w.model.rows[-1].flow=="return"
        assert w.prototype_action.isEnabled()
        assert ("w0 = adjust(w0, w1);" if w is a else "r0 = adjust(r0, r1);") in w.source.text
        assert all(t in w.source.text for t in ("load32","do {","} while","} else {","if ("))
        assert "flags_ne" in w.source.text and len(w.blocks)>=4
        assert any(k=="call" for _,k in w.decoder.inbound[names["adjust"]])
        assert w.go(names["adjust"])
        proto="int32_t adjust(int32_t arg1, int32_t arg2)"
        with patch.object(QInputDialog,"getText",return_value=(proto,True)):
            w.prototype_action.trigger()
        assert proto in w.source.text,w.source.text
        assert w.go(va)
        assert any(e[3]=="Analyst prototype · direct call" for e in w.source.evidence)
        w.tools.undo.trigger()
        assert not w.image.prototype_edits
        w.tools.redo.trigger()
        assert names["adjust"] in w.image.prototype_edits
        w.flow_facts.trigger()
        assert w.research.flow.topLevelItemCount()>0
        export_report(root/"test.html",w.image,w.model.rows,w.research,w.annotations)
        assert "ARM register lift" in (root/"test.html").read_text(encoding="utf8")
        export(root/"test.json",w.research)
        assert json.loads((root/"test.json").read_text())["architecture"]==w.image.arch
    a.go(a.focus)
    app.processEvents()
    if os.getenv("EREVOS_SCREENSHOTS"):
        assert h.grab().save(str(Path(os.environ["EREVOS_SCREENSHOTS"])/"Erevos-Architecture.png"))
    a.start_compare(t.file_path)
    wait()
    assert len(a.research.pairs)==2 and all(p.status=="Cross-arch" and p.score is None for p in a.research.pairs)
    assert h.close()
    workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
    h=Desktop(root/"last.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.show()
    h.start([])
    wait()
    assert h.tabs.currentWidget().image.arch=="ARM64"
    assert h.tabs.currentWidget().image.prototype_edits
    assert h.close()
    print("PASS four PE architectures, Thumb pointers, unwind ranges, CFG, calls, lifts, data flow, reports, diff and restore")

