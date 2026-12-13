"""Offscreen desktop QA. Isolated workspace, local test libraries only."""
from pathlib import Path
import tempfile,time,os
from PyQt6.QtWidgets import QApplication,QFileDialog,QTabBar,QMessageBox
from unittest.mock import patch
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFontDatabase
from PyQt6.QtTest import QTest
from erevos import workspace,project
from erevos.studio import Desktop

app=QApplication([])
assert app.platformName()=="offscreen"
app.setApplicationName("ErevosReleaseQA")
for family in ("segoeui","segoeuib","seguisb","consola","consolab","seguisym","segmdl2"):
    QFontDatabase.addApplicationFont(str(Path(os.environ["WINDIR"])/"Fonts"/(family+".ttf")))


def wait():
    start=time.monotonic()
    while any(w.jobs.jobs for w in h.windows()):
        assert time.monotonic()-start<70
        QTest.qWait(20)
    QTest.qWait(100)


def shot(name,width,height):
    h.resize(width,height)
    QTest.qWait(100)
    print(name,h.width(),h.height(),w.panes.sizes(),w.right.sizes(),w.editors.sizes(),flush=True)
    assert h.grab().save(f"build/qa-{name}.png")


with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
    h=Desktop(root/"test.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.resize(1366,768)
    h.show()
    w=h.tabs.currentWidget()
    shot("start",1280,720)
    assert w.welcome.open_file.isVisible() and not w.main_toolbar.isVisible()
    with patch.object(QFileDialog,"getOpenFileNames",return_value=([], "")) as chooser:
        w.welcome.open_file.click()
        assert chooser.called
    h.start(["build/engine.dll"])
    wait()
    w.go(next(va for va,name in w.image.exports.items() if name=="read_point"))
    shot("work",1366,768)
    assert w.main_toolbar.isVisible() and not w.listing.isColumnHidden(1)
    assert w.pseudo.gutter.isVisible()
    shot("small",1024,680)
    assert w.listing.isColumnHidden(1)
    w.bytes_action.trigger()
    assert not w.listing.isColumnHidden(1)
    w.bytes_action.trigger()
    assert w.listing.isColumnHidden(1)
    assert w.go_button.isVisible() and w.research.expand.isVisible()
    for pane,button in w.zoom_buttons.items():
        before=[s.sizes() for s in (w.panes,w.right,w.editors)]
        button.click()
        QTest.qWait(40)
        assert w.maximized_pane is pane and pane.isVisible()
        assert all(not other.isVisible() for other in w.zoom_buttons if other!=pane)
        assert h.checkpoint()
        layout=project.read(h.session)["tabs"][0]["layout"]
        assert all(min(size)>0 for size,_ in layout.values()),layout
        button.click()
        QTest.qWait(40)
        assert all(panel.isVisible() for panel in w.zoom_buttons)
        after=[s.sizes() for s in (w.panes,w.right,w.editors)]
        assert all(abs(a-b)<=2 for old,new in zip(before,after) for a,b in zip(old,new)),(before,after)
    w.zoom_action.trigger()
    assert w.maximized_pane is not None
    w.zoom_action.trigger()
    assert w.maximized_pane is None
    w.find.trigger()
    w.find_strip.field.setText("mov")
    assert w.find_strip.count.text()=="1 / 2",w.find_strip.count.text()
    w.next_hit.trigger()
    assert w.current.va==w.model.rows[1].va
    w.prev_hit.trigger()
    assert w.current.va==w.model.rows[0].va
    w.find_strip.field.setText("absent-needle")
    assert w.find_strip.count.text()=="No matches"
    w.find_strip.dismiss()
    w.keys_action.trigger()
    assert w.keys_dialog.isVisible()
    w.keys_dialog.reject()
    w.research.browse_strings.click()
    assert w.symbols.currentItem()
    w.zoom(w.research)
    w.tools.reset_layout()
    assert not w.maximized_pane
    w.tools.toggle("Inspector")
    w.tools.dock("Inspector")
    assert w.inspect.isVisible()
    w._go_focus()
    assert w.address_entry.selectedText()==w.address_entry.text()
    w.address_entry.setText("zzzz")
    w._go_text()
    assert "hexadecimal" in w.statusBar().currentMessage()
    w.go(w.focus)
    shot("wide",1680,980)
    h.open_paths(["build/x86_64.so","build/FieldNotes.apk"])
    wait()
    first,linux,android=h.windows()
    assert first is w
    h.tabs.setCurrentWidget(linux)
    w=linux
    w.go(next(va for va,name in w.image.exports.items() if name=="sum_point"))
    shot("portable",1440,860)
    assert w.research.intel.isVisible() and w.research.intel.topLevelItemCount()>0
    w.research.query.setText("not-a-match-qa")
    assert "No matching" in w.research.lead_detail.text()
    w.research.query.clear()
    h.tabs.setCurrentWidget(android)
    assert android.package_view.isVisible()
    shot("android",1140,760)
    h.tabs.tabBar().moveTab(2,1)
    assert h.tabs.indexOf(android)==1
    with patch.object(QMessageBox,"question",return_value=QMessageBox.StandardButton.Discard):
        h.tabs.tabBar().tabButton(1,QTabBar.ButtonPosition.RightSide).click()
    QTest.qWait(50)
    assert h.windows()==[first,linux]
    h.tabs.setCurrentWidget(first)
    w=first
    h.open_paths(["build/layout-x64.dll"])
    wait()
    w=h.tabs.currentWidget()
    w.go(next(va for va,name in w.image.exports.items() if name=="choice"))
    w.research.tabs.setCurrentIndex(4)
    shot("listing",1520,910)
    from erevos.desk import Desk,local_key,rename
    assert w.bytes.extraSelections()[0].cursor.selectedText()==w.current.raw.hex(" ").upper()
    assert local_key(w,"arg1")=="arg1"
    with patch.object(workspace.QInputDialog,"getText",return_value=("selectorValue",True)):
        rename(w,"arg1","arg1")
    assert "selectorValue" in w.source.text
    assert not w.set_alias(w.focus,"arg1","")
    w.share_ai.trigger()
    panel=w.summary_dialog
    QTest.qWait(50)
    assert w.image.name not in panel.input.toPlainText() and not panel.copy.isEnabled()
    with patch.object(QFileDialog,"getSaveFileName",return_value=(str(root/"demo.erevos-ai.json"),"")):
        panel.save()
    assert panel.copy.isEnabled()
    for client,expected in [("Claude Code","claude mcp"),("Ollama","ollama_chat.py"),("ChatGPT","--http"),("OpenCode","opencode mcp")]:
        panel.client.setCurrentText(client)
        assert expected in panel.output.toPlainText()
    panel.note.setText("Reviewed by analyst")
    assert not panel.copy.isEnabled()
    panel.note.clear()
    assert panel.grab().save("build/qa-external-ai.png")
    panel.reject()
    desk=Desk(w)
    desk.show()
    QTest.qWait(50)
    assert "Dispatches on" in desk.summary["purpose"]
    assert desk.grab().save("build/qa-explain.png")
    desk.tabs.setCurrentIndex(1)
    QTest.qWait(80)
    assert desk.summary["edges"] and desk.graph.scene().items()
    assert desk.grab().save("build/qa-evidence.png")
    desk.tabs.setCurrentIndex(2)
    desk.case.setText("Release QA")
    desk.note.setPlainText("switch")
    desk.save()
    assert desk.records.topLevelItemCount()==1
    assert desk.db.exists("Release QA",w.image.sha256,w.focus)
    desk.records.setCurrentItem(desk.records.topLevelItem(0))
    assert "switch" in desk.detail.toPlainText()
    with patch.object(QFileDialog,"getSaveFileName",return_value=(str(root/"brief.pdf"),"")):
        desk.export()
    assert (root/"brief.pdf").read_bytes().startswith(b"%PDF")
    (Path("build")/"qa-brief.pdf").write_bytes((root/"brief.pdf").read_bytes())
    desk.close()
    w.code_tabs.setCurrentIndex(1)
    shot("graph",1520,910)
    assert h.close()
    print("PASS release UI, start, compact listing, all pane sizes, checkpoint, docking, tab reorder, ELF, APK and graph")

