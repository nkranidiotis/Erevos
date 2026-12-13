import tempfile,time
from pathlib import Path
from PyQt6.QtWidgets import QApplication
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from erevos import workspace,project,type_ui
from erevos.studio import Desktop
from erevos.report import export_report

app=QApplication([])
assert app.platformName()=="offscreen"
app.setApplicationName("ErevosTypeTest")
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
    type_ui.library_path=lambda:root/"library.types"
    h=Desktop(root/"last.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.show()
    h.start(["build/x86_64.so","build/x86_64.dylib","build/classes.dll"])
    start=time.monotonic()
    while any(w.jobs.jobs for w in h.windows()):
        if time.monotonic()-start>75:raise TimeoutError
        QTest.qWait(20)
    QTest.qWait(100)
    linux,mac,pe=h.windows()
    for w in (linux,mac):
        h.tabs.setCurrentWidget(w)
        addr=next(a for a,n in w.image.exports.items() if n.endswith("sum_point"))
        assert w.go(addr) and w.library_action.isEnabled()
        dlg=type_ui.Library(w)
        if w is linux:
            dlg.infer()
            assert "Recovered1" in dlg.editor.toPlainText(),dlg.status.text()
            dlg.save()
            assert type_ui.library_path().exists()
        else:assert "Recovered1" in dlg.types
        dlg.kind.setCurrentText("Packet")
        assert dlg.bind.isEnabled(),(dlg.status.text(),w.raw_source.text)
        dlg.bind.click()
        assert "arg1->payload.raw" in w.source.text and "arg1->status" in w.source.text,w.source.text
        assert len(w.source.line_to_row)==len(w.source.text.split("\n"))
        w.tools.undo.trigger()
        assert "arg1->field_0" in w.source.text
        w.tools.redo.trigger()
        assert "class Packet" in w.source.text
        type_ui.Library(w).commit(True)
        assert "class Packet" not in w.source.text
    h.tabs.setCurrentWidget(pe)
    dlg=type_ui.Library(pe)
    root_item=next(dlg.tree.topLevelItem(i) for i in range(dlg.tree.topLevelItemCount()) if dlg.tree.topLevelItem(i).text(0)=="Combined")
    assert root_item.child(0).child(0).text(0)=="Basic"
    dlg.jump(root_item.child(2).child(0),0)
    assert any("MSVC base" in e[2] for e in pe.source.evidence),pe.source.evidence
    export_report(root/"report.html",pe.image,pe.model.rows,pe.research,pe.annotations)
    assert "MSVC inheritance" in (root/"report.html").read_text(encoding="utf8")
    assert h.close()
print("PASS shared types across ELF and Mach-O, undo, redo, detach, PE class tree, navigation and HTML")

