"""Qt integration on benign, locally compiled versions.c, layout.c and system PE files."""
import os
from pathlib import Path
import tempfile
import time
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication,QFileDialog,QDialog
from erevos.workspace import Workbench
from erevos.session import AnnotationStore
from erevos.report import export_report


def wait():
    start = time.monotonic()
    while ui.jobs.jobs:
        if time.monotonic()-start>60:
            raise TimeoutError("Background analysis timed out")
        QTest.qWait(20)
    app.processEvents()


def load(path):
    ui.load(str(path))
    wait()
    assert ui.image.name == Path(path).name,ui.statusBar().currentMessage()
    ui.annotations = AnnotationStore(ui.image.sha256, folder)


def shot(widget,name):
    app.processEvents()
    if os.getenv("EREVOS_SCREENSHOTS"):
        assert widget.grab().save(str(Path(os.environ["EREVOS_SCREENSHOTS"])/name))


open_dialog = QDialog.open
def hidden(dialog):
    dialog.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    open_dialog(dialog)
QDialog.open = hidden

app = QApplication([])
app.setOrganizationName("ErevosTests")
app.setApplicationName("FunctionTests")
ui = Workbench()
ui.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
ui.show()
with tempfile.TemporaryDirectory() as tmp:
    folder = Path(tmp)
    load(Path(os.environ["SystemRoot"])/"System32"/"sc.exe")
    ui.research.mode.setCurrentText("Call paths")
    table=ui.research.paths_table
    assert table.topLevelItemCount()>0
    table.itemActivated.emit(table.topLevelItem(0),0)
    assert ui.research.behavior.topLevelItem(0).childCount()>0
    ui.functions_action.trigger()
    browser = ui.function_dialog
    browser.only.setChecked(True)
    assert browser.p and browser.p.suggestion
    va = browser.p.va
    val = browser.value.text()
    assert val
    shot(browser,"Erevos-Functions.png")
    browser.only.setChecked(False)
    browser.apply.click()
    assert ui.decoder.names[va] == val
    assert ui.annotations.names[va] == val
    browser.reset.click()
    assert va not in ui.annotations.names
    browser.only.setChecked(True)
    browser.apply_visible()
    assert ui.annotations.names[va]==val
    assert len(ui.annotations.names)>1
    browser.close()
    ui.tools.undo.trigger()
    assert not ui.annotations.names
    assert ui.decoder.names[va]!=val
    load("build/layout-x64.dll")
    entry = next(va for va,name in ui.image.exports.items() if name=="evaluate")
    ui.go(entry)
    ui.functions_action.trigger()
    browser = ui.function_dialog
    assert browser.p.va == entry
    assert browser.options.topLevelItemCount()>1
    browser.options.setCurrentItem(browser.options.topLevelItem(1))
    value = browser.value.text()
    assert value
    browser.apply.click()
    assert value in ui.pseudo.toPlainText()
    reread = AnnotationStore(ui.image.sha256,folder)
    reread.load()
    assert value in reread.locals[entry].values()
    browser.close()
    load("build/before.dll")
    QFileDialog.getOpenFileName = staticmethod(lambda *_:(str(Path("build/after.dll").resolve()),""))
    ui.diff_action.trigger()
    wait()
    view = ui.diff_dialog
    assert view.isVisible()
    assert view.table.topLevelItemCount()==6
    assert view.table.currentItem().text(0)=="Changed"
    assert "total" in view.table.currentItem().text(1)
    view.changed.setChecked(True)
    assert view.lines.topLevelItemCount()==3
    view.changed.setChecked(False)
    view.resize(1260,660)
    shot(view,"Erevos-Function-Diff.png")
    view.mode.setCurrentIndex(1)
    assert view.lines.topLevelItemCount()>0
    assert "total(" in view.lines.topLevelItem(0).text(1)
    shot(view,"Erevos-C-Diff.png")
    view.query.setText("round_up")
    assert not view.jump.isEnabled()
    view.query.clear()
    view.query.setText("total")
    view.jump.click()
    assert ui.decoder.names[ui.focus]=="total"
    out = folder/"report.html"
    export_report(out,ui.image,ui.model.rows,ui.research,ui.annotations)
    assert all(fragment in out.read_text(encoding="utf-8") for fragment in
               ["Function fingerprints","Function diff","Unique export","round_up","twice"])
    load("build/after.dll")
    assert ui.research.candidate_index is None and not ui.research.pairs
    print("PASS: suggestions, apply, restore, local persistence, comparison, filtering, listing jump, HTML and reset")
ui.close()


