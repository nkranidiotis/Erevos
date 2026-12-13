"""Interactive function evidence and local case notebook."""
from pathlib import Path
import sqlite3
import re

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor,QPen,QBrush,QFont
from PyQt6.QtWidgets import (QDialog,QVBoxLayout,QHBoxLayout,QTabWidget,QWidget,
    QPushButton,QLineEdit,QPlainTextEdit,QGraphicsScene,QGraphicsView,QMessageBox,QFileDialog,QInputDialog)
from .research_panel import EvidenceTable,button,text,ROLE
from .cases import Cases
from .explain import explain
from .naming import variable_options,allowed
from .brief import pdf


def local_key(w,token):
    aliases=w.annotations.locals.get(w.focus,{})
    return next((k for k,*_ in variable_options(w.raw_source) if aliases.get(k,k)==token),None)


def rename(w,key,token):
    value,ok=QInputDialog.getText(w,"Rename local","Function-scoped identifier",text=token)
    if not ok or value==token:
        return
    if value and (not allowed(value) or value in set(re.findall(r"\b\w+\b",w.source.text)) or
                  value in {k for k,*_ in variable_options(w.raw_source) if k!=key}):
        w._message("Choose a unique C identifier.")
        return
    error=w.set_alias(w.focus,key,value if value!=key else "")
    if error:
        w._message(error)


def jump_token(w,token,row):
    from .decompile import identifier
    if row.target in w.decoder.names and identifier(w.decoder.names[row.target])==token:
        return w.go(row.target)
    return False


class Graph(QGraphicsView):
    def __init__(self,parent):
        super().__init__()
        self.owner=parent
        self.setScene(QGraphicsScene(self))
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)

    def draw(self,center):
        self.center=center
        scene=self.scene()
        scene.clear()
        edges=self.owner.summary["edges"]
        ins=[e for e in edges if e["destination"]==center]
        outs=[e for e in edges if e["origin"]==center]
        height=max(1,min(32,max(len(ins),len(outs))))*62
        self.owner.hint.setText(f"{len(ins)} incoming · {len(outs)} outgoing   /   Up to 32 per side. Click to trace, double-click to open.")
        def node(x,y,va,detail,accent):
            rect=scene.addRect(0,0,218,49,QPen(QColor(accent)),QBrush(QColor("#182635")))
            rect.setPos(x,y)
            rect.setData(0,va)
            rect.setToolTip(detail)
            for i,label in enumerate((hex(va) if va is not None else "Unknown",detail)):
                t=scene.addSimpleText(label.replace("\n"," ")[:26],QFont("Consolas",9))
                t.setBrush(QColor(accent if not i else "#d7e4f0"))
                t.setParentItem(rect)
                t.setPos(8,4+20*i)
        for side,group in enumerate((ins,outs)):
            for i,e in enumerate(group[:32]):
                y=height/2+(i-(min(32,len(group))-1)/2)*62
                x1,x2=(218,295) if not side else (513,590)
                y1,y2=(y,height/2) if not side else (height/2,y)
                pen=QPen(QColor("#6b99b6"))
                scene.addLine(x1,y1,x2,y2,pen)
                scene.addLine(x2-6,y2-4,x2,y2,pen)
                scene.addLine(x2-6,y2+4,x2,y2,pen)
                node(590*side,y-24,e["destination"] if side else e["origin"],
                     e["kind"]+" · "+e["label"],"#91bfea" if not side else "#efbe79")
        node(295,height/2-24,center,self.owner.instructions.get(center,"Reference"),"#71e0c3")
        scene.setSceneRect(scene.itemsBoundingRect().adjusted(-10,-10,10,10))
        self.centerOn(404,height/2)

    def mousePressEvent(self,event):
        item=self.itemAt(event.pos())
        while item and item.parentItem():
            item=item.parentItem()
        self.clicked_node=bool(item and item.data(0) is not None)
        if self.clicked_node:
            self.draw(item.data(0))
            return
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self,event):
        if getattr(self,"clicked_node",False):
            self.owner.open_va(self.center)


class Desk(QDialog):
    def __init__(self,w):
        super().__init__(w)
        self.w=w
        self.summary=s=explain(w.decoder,w.focus,w.model.rows,w.source)
        self.instructions={r.va:r.text for r in w.model.rows}
        self.setWindowTitle("EREVOS   /   Explain")
        self.resize(930,640)
        layout=QVBoxLayout(self)
        top=QHBoxLayout()
        heading=text(f"{s['name']}   ·   {w.focus:#x}   /   {s['basis']}")
        heading.setStyleSheet("font-size:16px;color:#7fe3c7;font-weight:600")
        heading.setMinimumWidth(0)
        top.addWidget(heading,1)
        top.addWidget(button("Export PDF…",self.export))
        layout.addLayout(top)
        layout.addWidget(text(s["scope"]))
        self.tabs=QTabWidget()
        layout.addWidget(self.tabs)
        def page(title):
            widget=QWidget()
            self.tabs.addTab(widget,title)
            return QVBoxLayout(widget)
        overview=page("Explain")
        box=QPlainTextEdit()
        box.setReadOnly(True)
        box.setMaximumHeight(155)
        box.setPlainText("\n".join([s["signature"],""]+
            [s["purpose"]]+["Review · "+x for x in s["limits"]]))
        overview.addWidget(box)
        evidence=EvidenceTable(["Site","Evidence","Interpretation"],(145,150))
        overview.addWidget(evidence)
        for x in s["effects"]:
            evidence.row(hex(x["site"]),"Possible effect",x["description"],location=x["site"])
        for i,k,t,d in w.source.evidence:
            va=w.model.rows[i].va
            evidence.row(hex(va),k,t+" · "+d,location=va)
        for x in s["returns"]:
            evidence.row(hex(x["site"]),"Return",x["type"]+" · "+x["value"],location=x["site"])
        for edge in s["edges"]:
            if edge["kind"] not in ("read","phi"):
                evidence.row(hex(edge["origin"]),edge["kind"],edge["label"],location=edge["origin"])
        evidence.location_opened.connect(self.open_va)
        graph=page("Evidence graph")
        self.hint=text()
        graph.addWidget(self.hint)
        self.graph=Graph(self)
        graph.addWidget(self.graph,3)
        table=EvidenceTable(["Source","Destination","Relation","Value or reference"],(150,150,110))
        graph.addWidget(table,2)
        for x in s["edges"][:4096]:
            table.row(hex(x["origin"]),hex(x["destination"]) if x["destination"] is not None else "?",
                      x["kind"],x["label"],location=x["origin"])
        table.currentItemChanged.connect(lambda item,_: self.graph.draw(item.data(0,ROLE)) if item else None)
        table.location_opened.connect(self.open_va)
        center=w.current.va if w.current else w.focus
        if s["edges"] and not any(center in (x["origin"],x["destination"]) for x in s["edges"]):
            center=s["edges"][0]["origin"]
        self.graph.draw(center)
        case=page("Case notebook")
        self.query=QLineEdit()
        self.query.setPlaceholderText("Search saved cases, SHA-256, functions or notes · Enter")
        case.addWidget(self.query)
        self.records=EvidenceTable(["Case","Sample","Function","Updated UTC"],(185,230,220))
        case.addWidget(self.records)
        self.detail=QPlainTextEdit()
        self.detail.setReadOnly(True)
        case.addWidget(self.detail)
        self.case=QLineEdit()
        self.case.setPlaceholderText("Case name for the current function")
        case.addWidget(self.case)
        self.note=QPlainTextEdit()
        self.note.setPlaceholderText("Notes for the current function only")
        self.note.setMaximumHeight(85)
        case.addWidget(self.note)
        case.addWidget(button("Save current function to case",self.save))
        self.records.currentItemChanged.connect(self.review)
        self.records.location_opened.connect(self.reopen)
        self.query.returnPressed.connect(self.refresh)
        self.query.setMaxLength(260)
        self.tabs.currentChanged.connect(lambda i:self.refresh() if i==2 else None)
        for b in self.findChildren(QPushButton):
            if hasattr(b,"setAutoDefault"):
                b.setAutoDefault(False)

    def open_va(self,va):
        if self.w.go(va):
            self.accept()

    def refresh(self):
        try:
            self.db=Cases(self.w.annotations.path.parent.parent/"cases.sqlite3")
            self.entries=self.db.search(self.query.text())
            self.records.clear()
            self.detail.clear()
            for i,x in enumerate(self.entries):
                self.records.row(x["case"],x["file"],x["summary"]["name"],x["updated"],location=i)
        except (OSError,ValueError,sqlite3.Error) as exc:
            self.detail.setPlainText(str(exc))

    def review(self,item,_):
        if item:
            x=self.entries[item.data(0,ROLE)]
            s=x["summary"]
            self.detail.setPlainText("\n".join([x["digest"],s.get("signature",s["name"]),s.get("purpose",""),x["note"]]+
                [e["description"] for e in s.get("effects",[])]+s.get("limits",[])))

    def reopen(self,index):
        x=self.entries[index]
        if x["digest"]==self.w.image.sha256:
            self.open_va(x["address"])
        else:
            self.detail.appendPlainText("Open the matching sample to navigate to this address.")

    def save(self):
        try:
            case=self.case.text().strip()
            if not hasattr(self,"db"):
                return
            if self.db.exists(case,self.w.image.sha256,self.w.focus):
                if QMessageBox.question(self,"Replace note","Replace this function’s saved snapshot and note?")!=QMessageBox.StandardButton.Yes:
                    return
            self.db.save(case,self.w.image,self.summary,self.note.toPlainText())
            self.query.setText(case)
            self.refresh()
        except (ValueError,OSError,sqlite3.Error) as exc:
            self.detail.setPlainText(str(exc))

    def export(self):
        w=self.w
        path,_=QFileDialog.getSaveFileName(self,"Export analyst briefing","erevos-brief.pdf","PDF (*.pdf)")
        if not path:
            return
        try:
            if Path(path).suffix.lower()!=".pdf" or Path(path).resolve()==Path(w.file_path).resolve():
                raise OSError("Choose a separate PDF file.")
            pdf(dict(file=w.image.name,sha256=w.image.sha256,format=w.image.format,
                     architecture=w.image.arch,overview=w.research.assessment.summary,
                     warnings=w.research.assessment.limits,total_functions=len(w.decoder.starts),
                     functions=[dict(self.summary,code=w.source.text)]),path)
            self.w._message("PDF briefing saved.")
        except OSError as exc:
            QMessageBox.warning(self,"Export failed",str(exc))
