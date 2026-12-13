"""Static workspace integration checks with two self-built fixture DLLs."""
import tempfile, os, time, json
from pathlib import Path
from PyQt6.QtWidgets import QApplication,QFileDialog
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from erevos.studio import Desktop,project
from erevos import workspace
from erevos.trace import Trace,Event

app=QApplication([])
app.setApplicationName("ErevosWorkspaceTest")
def wait(host):
    until=time.monotonic()+25
    while any(w.jobs.jobs for w in host.windows()):
        assert time.monotonic()<until
        QTest.qWait(20)
    QTest.qWait(80)

def create(args):
    h=Desktop(root/"last.erevos")
    h.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    h.resize(1520,960)
    h.show()
    h.start(args)
    wait(h)
    return h

with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp)
    workspace.AnnotationStore=lambda sha:project.AnnotationStore(sha,root)
    path=root/"Example.erevos"
    QFileDialog.getSaveFileName=lambda *_:(str(path),"")
    h=create(["build/engine.dll","build/layout-x64.dll"])
    w,b=h.windows()
    assert w.image and b.image and w.image.sha256!=b.image.sha256
    h.tabs.setCurrentIndex(0)
    w.tools.palette()
    p=w.tools.dialog
    p.search.setText("read_point")
    p.execute()
    QTest.qWait(40)
    va=w.current.va
    assert w.image.exports[va]=="read_point"
    w.tools.book.trigger()
    w.tools.set_color("Mint")
    w.tools.undo.trigger()
    assert not w.annotations.colors and va in w.annotations.bookmarks
    w.tools.redo.trigger()
    assert w.annotations.colors[va]=="Mint" and not b.annotations.bookmarks
    assert h.save()
    app.processEvents()
    if os.getenv("EREVOS_SCREENSHOTS"):
        assert h.grab().save(str(Path(os.environ["EREVOS_SCREENSHOTS"])/"Erevos-Workspace.png"))
    from erevos.research import RuleResult,RuleHit
    w._rules_loaded(w.image,RuleResult(1,(RuleHit("Sample","fixture","$a",0,2),),("fixture",),False),"")
    w._trace_loaded(w.image,Trace((Event(0,"test","start",None,(("rax","0x5"),)),)),None)
    w.start_compare("build/layout-x64.dll")
    wait(h)
    w.symbol_filter.setText("read")
    w.tools.toggle("Research")
    h.tabs.setCurrentIndex(1)
    assert w.tools.floats["Research"].isHidden()
    h.tabs.setCurrentIndex(0)
    assert w.tools.floats["Research"].isVisible()
    assert h.save()
    assert h.close()
    h=create([])
    w,b=h.windows()
    assert w.current.va==va and w.annotations.colors[va]=="Mint"
    assert w.symbol_filter.text()=="read" and w.research.trace.events[0].event=="start"
    assert w.research.rule_result.hits[0].name=="Sample"
    assert w.research.candidate_image.sha256==b.image.sha256
    assert "Research" in w.tools.floats
    w.tools.floats["Research"].close()
    assert not w.tools.floats and w.right.count()==2
    assert h.restore(path)
    wait(h)
    assert va in h.windows()[0].annotations.bookmarks
    data=project.read(path)
    data["tabs"][0]["path"]=data["tabs"][1]["path"]
    path.write_text(json.dumps(data))
    assert h.restore(path)
    wait(h)
    assert h.windows()[0].image is None and h.windows()[0].pending
    assert h.windows()[1].image and not h.windows()[1].annotations.bookmarks
    assert h.close()
    print("PASS workspace: tabs, palette, bookmark, undo/redo, color, trace, comparison, layout, session, project and SHA mismatch")

