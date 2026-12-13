"""Static-only synthetic PE exercise. Never execute the input."""
import tempfile, os, time, json
from pathlib import Path
from PyQt6.QtWidgets import QApplication,QFileDialog
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from erevos.studio import Desktop
from erevos.report import export_report

app=QApplication([])
app.setApplicationName("ErevosTriageTest")

def wait(w):
    end=time.monotonic()+30
    while w.jobs.jobs:
        assert time.monotonic()<end
        QTest.qWait(20)
    QTest.qWait(80)

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    source=root/"evidence-demo.dll"
    data=Path("build/engine.dll").read_bytes()
    tail=(b"site https://sample.invalid/check\0"+b"192.0.2.12 192.0.2.12\0"+
          b"demo@example.invalid\0"+b"HKCU\\Software\\Demo\0"+r"\\.\pipe\demo".encode("utf-16le"))
    tail+=b"\x00"+b"https://docs.invalid/guide".hex().encode()
    source.write_bytes(data+tail)
    h=Desktop(root/"session.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.resize(1520,970)
    h.show()
    h.start([source])
    w=h.tabs.currentWidget()
    wait(w)
    w.go(next(va for va,name in w.image.exports.items() if name=="read_point"))
    w.triage_action.trigger()
    w.right.setSizes([460,420])
    r=w.research
    assert r.triage.isVisible()
    QTest.qWait(100)
    if os.getenv("EREVOS_SCREENSHOTS"):
        assert h.grab().save(str(Path(os.environ["EREVOS_SCREENSHOTS"])/"Erevos-Triage.png"))
    r.mode.setCurrentText("Decoded")
    assert [r.triage.topLevelItem(i).text(2) for i in range(r.triage.topLevelItemCount())
            if not r.triage.topLevelItem(i).isHidden()]==["https://docs.invalid/guide"]
    r.mode.setCurrentText("Network")
    r.query.setText("sample.invalid")
    items=[r.triage.topLevelItem(i) for i in range(r.triage.topLevelItemCount())]
    match,=[it for it in items if not it.isHidden()]
    r.triage.itemActivated.emit(match,0)
    assert w.address_entry.text()==f"file:{len(data)+5:X}"
    assert w.inspect.currentWidget()==w.bytes
    path=root/"data.json"
    QFileDialog.getSaveFileName=lambda *_:(str(path),"")
    r.save_json.click()
    obj=json.loads(path.read_text(encoding="utf8"))
    assert any(o["kind"]=="Pipe" for o in obj["observations"])
    assert obj["hashes"]["SHA-256"]==w.image.sha256
    export_report(root/"test.html",w.image,w.model.rows,r,w.annotations)
    assert "sample.invalid/check" in (root/"test.html").read_text(encoding="utf8")
    assert h.close()
    h=Desktop(root/"session.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.show()
    h.start([])
    w=h.tabs.currentWidget()
    wait(w)
    assert w.research.query.text()=="sample.invalid" and w.research.mode.currentText()=="Network"
    assert source.read_bytes()==data+tail
    assert h.close()
    print("PASS static triage, filtering, byte navigation, JSON, HTML, resume, input integrity")

