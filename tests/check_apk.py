"""Integration with aapt2 and D8 output from tests/android."""
import json, tempfile, time, os
from pathlib import Path
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication,QFileDialog
from erevos.studio import Desktop
from erevos.local_ai import evidence

app=QApplication([])
app.setApplicationName("ErevosApkTest")
def wait():
    start=time.monotonic()
    while any(w.jobs.jobs for w in h.windows()):
        assert time.monotonic()-start<30
        QTest.qWait(20)
    QTest.qWait(100)

def create(files):
    global h
    h=Desktop(root/"last.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.resize(1370,860)
    h.show()
    h.start(files)
    wait()
    return h.windows()

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    pe,w=create(["build/engine.dll","build/FieldNotes.apk"])
    assert w.image.package=="org.example.fieldnotes"
    assert not w.image.warnings
    assert pe.decoder and pe.panes and not w.decoder
    assert not w.import_action.isEnabled() and w.json_action.isEnabled()
    facts=evidence(w)
    assert facts["explicitly_exported"]==1 and "CAMERA" in facts["selected_permissions"]
    assert "fieldnotes" not in json.dumps(facts) and evidence(pe)["format"]=="Windows PE"
    assert any(r[0]=="Classes" and r[1].endswith(".Notes") for r in w.image.rows)
    assert any(r[0]=="Methods" and r[1]=="docs" for r in w.image.rows)
    if os.getenv("EREVOS_SCREENSHOTS"):
        assert h.grab().save(str(Path(os.environ["EREVOS_SCREENSHOTS"])/"Erevos-Android.png"))
    w.package_view.select("Network")
    w.package_view.query.setText("invalid")
    assert w.package_view.table.topLevelItemCount()==1
    for fmt,action in (("json",w.json_action),("html",w.export_action)):
        path=root/("report."+fmt)
        QFileDialog.getSaveFileName=lambda *_:(str(path),"")
        action.trigger()
        raw=path.read_text(encoding="utf8")
        assert "https://docs.example.invalid/fieldnotes" in raw
        if fmt=="html":
            assert "&lt;init&gt;" in raw
    w.ai_button.click()
    wait()
    panel=w.summary_dialog
    assert "fieldnotes" not in panel.input.toPlainText().lower()
    panel.indicators.setChecked(True)
    assert "https://docs.example.invalid/fieldnotes" in panel.input.toPlainText()
    w.summary_dialog.reject()
    assert h.close()
    pe,w=create([])
    assert w.package_view.query.text()=="invalid" and w.package_view.mode.currentText()=="Network"
    assert h.close()
    print("PASS binary Android manifest, DEX, filtering, external AI preview, exports and mixed-session restore")

