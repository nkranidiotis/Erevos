"""Qt query studio, local analysis and navigation. All outputs are temporary."""
import os,time,json,tempfile
from pathlib import Path
from PyQt6.QtWidgets import QApplication,QFileDialog,QDialog
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from erevos import plugin_ui,workspace,project
from erevos.studio import Desktop
from erevos.theme import ASSETS

app=QApplication([])
app.setApplicationName("ErevosPluginTest")
def wait():
    start=time.monotonic()
    while any(w.jobs.jobs for w in h.windows()):
        if time.monotonic()-start>40:raise TimeoutError("analysis")
        QTest.qWait(15)
    QTest.qWait(50)

def run(dialog):
    dialog.run_button.click()
    wait()
    assert dialog.result,dialog.status.text()
    return dialog.result["rows"]

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    plugin_ui.library_path=lambda:root
    workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
    original=QDialog.show
    def hidden(self):
        self.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
        original(self)
    plugin_ui.Studio.show=hidden
    h=Desktop(root/"last.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.show()
    assert not h.windows()[0].plugins_action.isEnabled()
    h.start(["build/engine.dll","build/FieldNotes.apk","build/apktest/classes.dex","build/x86_64.so","build/x86_64.dylib"])
    wait()
    for w,fmt in zip(h.windows(),("PE","APK","DEX","ELF","Mach-O"),strict=True):
        h.tabs.setCurrentWidget(w)
        assert w.plugins_action.isEnabled()
        w.plugins_action.trigger()
        d=w.plugin_dialog
        assert run(d)[0][1]==fmt
        if fmt in ("APK","DEX"):
            d.load_path(ASSETS/"plugins"/"Network evidence.sql")
            found=run(d)
            assert found
            d.table.itemActivated.emit(d.table.topLevelItem(0),0)
            assert w.package_view.query.text()==found[0][2]
            continue
        if fmt=="PE":
            d.load_path(ASSETS/"plugins"/"Across functions.sql")
            assert any(r[1]=="forward_value" and r[2]=="with_offset" for r in run(d))
        d.load_path(ASSETS/"plugins"/"Function explorer.sql")
        found=run(d)
        assert found
        d.table.itemActivated.emit(d.table.topLevelItem(0),0)
        assert w.current.va==found[0][0]
        w.plugins_action.trigger()
        d.load_path(ASSETS/"plugins"/"Current pseudocode.sql")
        assert [x[2] for x in run(d)]==w.source.text.splitlines()
        d.hide()
    w=h.windows()[0]
    h.tabs.setCurrentWidget(w)
    w.plugins_action.trigger()
    d=w.plugin_dialog
    script=root/"My strings.sql"
    QFileDialog.getSaveFileName=lambda *_:(str(script),"")
    d.editor.setPlainText("SELECT file_offset, value FROM strings WHERE instr(value,:term)")
    d.save_script()
    assert script.exists() and d.library.topLevelItem(1).childCount()==1
    d.load_item(d.library.topLevelItem(1).child(0))
    d.editor.setFocus()
    QTest.keyClick(d.editor,Qt.Key.Key_Return,Qt.KeyboardModifier.ControlModifier)
    wait()
    assert d.result and d.result["rows"],d.status.text()
    path=root/"report.json"
    QFileDialog.getSaveFileName=lambda *_:(str(path),"")
    d.export()
    assert json.loads(path.read_text(encoding="utf-8"))["sha256"]==w.image.sha256
    off=d.result["rows"][0][0]
    d.table.itemActivated.emit(d.table.topLevelItem(0),0)
    assert w.address_entry.text()==f"file:{off:X}"
    w.plugins_action.trigger()
    d.term.setText("unmatched")
    assert not d.save.isEnabled() and not d.result
    assert not run(d)
    d.editor.setPlainText("DELETE FROM strings")
    d.run()
    wait()
    assert not d.result and "read-only" in d.status.text()
    d.editor.setPlainText("SELECT count(*) FROM instructions a, instructions b, instructions c, instructions d, instructions e")
    d.run()
    d.stop.click()
    wait()
    assert not d.result and "cancel" in d.status.text().lower()
    d.editor.setPlainText("SELECT format, arch FROM sample")
    assert run(d)[0][0]=="PE"
    d.hide()
    assert h.close()
    print("PASS Query Studio, shortcuts, five formats, SQL library, navigation, JSON, cancellation and recovery")

