"""Static Qt test against the MSVC build of tests/engine.cpp."""
from pathlib import Path
import tempfile
import time
import os
from PyQt6.QtWidgets import QApplication,QInputDialog
from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from erevos.workspace import Workbench
from erevos.report import export_report


def load():
    w.load(str(Path("build/engine.dll").resolve()))
    start = time.monotonic()
    while w.jobs.jobs:
        if time.monotonic()-start>40:
            raise TimeoutError("analysis")
        QTest.qWait(20)
    assert w.image.name=="engine.dll"


def shot(name):
    app.processEvents()
    if os.getenv("EREVOS_SCREENSHOTS"):
        assert w.grab().save(str(Path(os.environ["EREVOS_SCREENSHOTS"])/name))


with tempfile.TemporaryDirectory() as tmp:
    app = QApplication([])
    app.setApplicationName("ErevosEngineTest")
    app.setOrganizationName("ErevosTests")
    import erevos.workspace as workspace
    store = workspace.AnnotationStore
    workspace.AnnotationStore = lambda digest:store(digest,Path(tmp))
    w = Workbench()
    w.setAttribute(Qt.WidgetAttribute.WA_DontShowOnScreen)
    w.resize(1540,965)
    w.show()
    load()
    funcs = {name:va for va,name in w.image.exports.items()}
    tables = [t for t in w.image.vtables if t[0]=="Scale"]
    assert tables and len(tables[0][2])==2
    for target in tables[0][2]:
        assert w.go(target)
        assert any(t=="MSVC virtual method" for _,_,t,_ in w.source.evidence)
    assert w.go(funcs["virtual_value"])
    assert "virtual_call(arg1, 1" in w.source.text
    assert w.go(funcs["read_point"])
    assert "return arg1->field_8->field_4" in w.source.text
    w.research.tabs.setCurrentIndex(4)
    w.research.pe.scrollToItem(w.research.pe.topLevelItem(5),w.research.pe.ScrollHint.PositionAtTop)
    w.code_tabs.parentWidget().parentWidget().setSizes([625,690])
    shot("Erevos-Nested.png")
    assert w.go(funcs["forward_value"])
    assert "forward_value(uint32_t arg1)" in w.source.text
    flow=w.research.flow
    assert any(flow.topLevelItem(i).text(1)=="Call arg1" for i in range(flow.topLevelItemCount()))
    assert "with_offset(/* arg1 */ arg1" in w.source.text
    assert w.go(funcs["with_offset"])
    w.flow_facts.trigger()
    assert "home_8" in w.source.text
    assert any(flow.topLevelItem(i).text(1)=="Caller arg1" for i in range(flow.topLevelItemCount()))
    assert any(k=="Stack read" for _,k,_,_ in w.source.flow)
    responses=iter([("int32_t with_offset(int32_t arg1)",True)])
    QInputDialog.getText=staticmethod(lambda *a,**kw:next(responses))
    w.prototype_action.trigger()
    assert w.source.text.startswith("int32_t with_offset(int32_t arg1)")
    load()
    w.go(funcs["forward_value"])
    assert "forward_value(int32_t arg1)" in w.source.text
    w.go(funcs["with_offset"])
    assert w.source.text.startswith("int32_t with_offset(int32_t arg1)")
    target = Path(tmp)/"engine.html"
    export_report(target,w.image,w.model.rows,w.research,w.annotations)
    html=target.read_text(encoding="utf-8")
    assert "MSVC class metadata" in html and "Cross-function data flow" in html
    from erevos.triage import export
    import json
    export(Path(tmp)/"flow.json",w.research)
    data=json.loads((Path(tmp)/"flow.json").read_text(encoding="utf8"))
    assert any(v["caller"]==funcs["forward_value"] and v["target"]==funcs["with_offset"] and
               v["role"]=="arg1" for v in data["bindings"])
    shot("Erevos-Frame.png")
    QInputDialog.getText=staticmethod(lambda *a,**kw:("",True))
    w.prototype_action.trigger()
    assert not w.annotations.prototypes and not w.image.prototype_edits
    assert "uint32_t with_offset(uint32_t arg1)" in w.source.text
    w.close()
    print("Verified MSVC Scale RTTI, virtual slot, nested types, stack flow, local call, prototype editing, reload, report and restore")

