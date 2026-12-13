"""End-to-end tests for real compiler output. Never launch input files."""
import os,time,tempfile,zipfile,shutil,struct,json
from pathlib import Path
from PyQt6.QtWidgets import QApplication,QFileDialog,QLineEdit,QComboBox
from PyQt6.QtCore import Qt,QTimer
from PyQt6.QtTest import QTest
from erevos.studio import Desktop
from erevos.native import open_native,Native
from erevos.managed import source
from erevos import workspace,project

app=QApplication([])
app.setApplicationName("ErevosPortableTest")
def wait():
    start=time.monotonic()
    while any(w.jobs.jobs for w in h.windows()):
        if time.monotonic()-start>75:raise TimeoutError("analysis")
        QTest.qWait(20)
    QTest.qWait(100)

def host(args):
    global h
    h=Desktop(root/"last.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.resize(1500,930)
    h.show()
    h.start(args)
    wait()
    return h.windows()

def edit():
    dlg=app.activeModalWidget()
    dlg.findChildren(QLineEdit)[0].setText("horizontal")
    dlg.findChildren(QComboBox)[0].setCurrentText("int32_t")
    dlg.accept()

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
    apk=root/"mixed.apk"
    shutil.copyfile("build/FieldNotes.apk",apk)
    with zipfile.ZipFile(apk,"a") as z:
        z.write("build/aarch64.so","lib/arm64-v8a/libexample.so")
    binaries=["build/x86_64.so","build/x86_64.dylib","build/fixture/Example.dll","build/apktest/classes.dex",apk]
    linux,mac,net,dex,android=host(binaries)
    h.tabs.setCurrentWidget(linux)
    for w in (linux,mac):
        address=next(a for a,n in w.image.exports.items() if n.endswith("add_numbers"))
        assert w.go(address) and "arg1 + arg2" in w.source.text
        assert w.research.tabs.tabText(4)==w.image.format
        assert not any(f.kind=="Overlay" for f in w.image.triage["rows"])
    va=next(a for a,n in linux.image.exports.items() if n=="sum_point")
    linux.go(va)
    assert linux.layout_action.isEnabled()
    QTimer.singleShot(100,edit)
    linux.layout_action.trigger()
    assert "int32_t horizontal;" in linux.source.text and "arg1->horizontal" in linux.source.text
    linux.tools.undo.trigger()
    assert "horizontal" not in linux.source.text
    linux.tools.redo.trigger()
    assert "horizontal" in linux.source.text
    for w,token in [(net,"foreach"),(dex,"String docs()"),(android,"String docs()")]:
        h.tabs.setCurrentWidget(w)
        assert w.source_button.isVisible()
        w.source_button.click()
        wait()
        view=w.lang_view
        assert token in view.code.toPlainText(),view.status.text()
        view.query.setText(token)
        view.find()
        assert view.code.textCursor().selectedText()==token
        target=root/("recovered."+view.ext)
        QFileDialog.getSaveFileName=lambda *_:(str(target),"")
        view.save.click()
        assert token in target.read_text(encoding="utf8")
        view.close()
    android.package_view.select("Native")
    android.package_view.activate(android.package_view.table.topLevelItem(0),0)
    wait()
    lib=h.tabs.currentWidget()
    assert lib.image.format=="ELF" and lib.image.arch=="ARM64"
    assert h.close()
    linux,mac,net,dex,android,lib=host([])
    assert lib.image.arch=="ARM64" and lib.member.endswith("libexample.so")
    assert "arg1->horizontal" in linux.source.text
    assert h.close()
    thin=Path("build/x86_64.dylib").read_bytes()
    fat=struct.pack(">7I",0xcafebabe,1,0x1000007,3,4096,len(thin),12).ljust(4096,b"\0")+thin
    universal=Native(fat,"universal")
    assert universal.exports and universal.offset(min(universal.exports))>=4096
    print("PASS ELF, Mach-O, universal slice, ABI, structure editing, C#, Java, source export, embedded .so and session")

