"""Shared definitions are edited explicitly. Opening a project never installs types."""
import re
from pathlib import Path
from PyQt6.QtCore import Qt,QStandardPaths
from PyQt6.QtWidgets import (QDialog,QVBoxLayout,QHBoxLayout,QLabel,QPlainTextEdit,
    QComboBox,QPushButton,QSplitter,QTreeWidget,QTreeWidgetItem,QTabWidget,QWidget,QFileDialog)
from . import type_library as lib
from .session import atomic_write


def library_path():
    root=QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppLocalDataLocation)
    return Path(root)/"library.types"


class Library(QDialog):
    def __init__(self,w):
        super().__init__(w)
        self.types={}
        self.w=w
        self.va=w.focus
        self.raw=getattr(w,"raw_source",None) if self.va is not None else None
        self.bound=w.annotations.structures.get(self.va,{}).get("shared","")
        self.setWindowTitle("EREVOS  /  Shared type library")
        self.resize(960,620)
        outer=QVBoxLayout(self)
        tabs=QTabWidget()
        outer.addWidget(tabs)
        page=QWidget()
        tabs.addTab(page,"Definitions")
        layout=QVBoxLayout(page)
        layout.addWidget(QLabel("Define dependencies first. Use byte offsets for records and field.member to select a union view."))
        bar=QHBoxLayout()
        layout.addLayout(bar)
        self.target=QComboBox()
        if self.raw:
            targets=re.findall(r"^(?:struct|union) ((?:Record_|Overlay_)\d+) \{",self.raw.text,re.M)
            targets.extend(m[2] for m in lib.ARG.finditer(self.raw.text))
            targets.extend(lib.switches(self.raw))
            self.target.addItems(list(dict.fromkeys(targets)))
        self.kind=QComboBox()
        bar.addWidget(QLabel("Target"))
        bar.addWidget(self.target,1)
        bar.addWidget(QLabel("Type"))
        bar.addWidget(self.kind,1)
        def button(row,text,fn):
            b=QPushButton(text)
            b.clicked.connect(fn)
            row.addWidget(b)
            return b
        button(bar,"Infer from target",self.infer)
        split=QSplitter()
        self.editor=QPlainTextEdit()
        self.preview=QPlainTextEdit()
        self.preview.setReadOnly(True)
        for view in (self.editor,self.preview):
            view.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
            split.addWidget(view)
        layout.addWidget(split,1)
        self.status=QLabel()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        if self.bound:layout.addWidget(QLabel("Active snapshot · "+self.bound.splitlines()[0]))
        row=QHBoxLayout()
        layout.addLayout(row)
        button(row,"Import…",self.load_file)
        button(row,"Export…",self.export)
        button(row,"Save library",self.save)
        row.addStretch()
        button(row,"Detach",lambda:self.commit(True)).setEnabled(bool(self.bound))
        self.bind=button(row,"Apply snapshot",self.commit)
        self.editor.textChanged.connect(self.validate)
        self.kind.currentTextChanged.connect(self.render)
        self.target.currentTextChanged.connect(self.render)
        path=library_path()
        if path.exists():self.read(path)
        else:
            self.editor.setPlainText(lib.EXAMPLE)
            self.kind.setCurrentText("Packet")
        if self.bound:
            target,name=self.bound.splitlines()[0].split()
            self.target.setCurrentText(target)
            self.kind.setCurrentText(name)
        self.tree=QTreeWidget()
        self.tree.setHeaderLabels(["Class / base / virtual method","Object location","VA"])
        self.tree.setColumnWidth(0,350)
        self.tree.setColumnWidth(1,340)
        classes=getattr(w.image,"classes",())
        tabs.addTab(self.tree,f"MSVC RTTI  ·  {len(classes)}")
        if not classes:QTreeWidgetItem(self.tree,["No validated MSVC x64 hierarchy in this file."])
        for c in classes:
            root=QTreeWidgetItem(self.tree,[c.name,"Complete object",hex(c.hierarchy)])
            stack=[root]
            for b in c.bases:
                stack=stack[:b.depth]
                stack.append(QTreeWidgetItem(stack[-1],[b.name,b.location,hex(b.descriptor)]))
            for va,methods,delta in c.tables:
                table=QTreeWidgetItem(root,["vtable",f"object +{delta}",hex(va)])
                for i,method in enumerate(methods):
                    item=QTreeWidgetItem(table,[f"[{i}]  "+w.decoder.names.get(method,"method"),"Double-click to open",hex(method)])
                    item.setData(0,Qt.ItemDataRole.UserRole,hex(method))
            root.setExpanded(True)
        self.tree.itemDoubleClicked.connect(self.jump)
        if classes:tabs.setCurrentIndex(1)
        close=QHBoxLayout()
        outer.addLayout(close)
        close.addStretch()
        button(close,"Close",self.reject)
        for b in self.findChildren(QPushButton):b.setAutoDefault(False)

    def jump(self,item,column):
        addr=item.data(0,Qt.ItemDataRole.UserRole)
        if addr:
            self.accept()
            self.w.go(int(addr,16))

    def validate(self):
        old=self.kind.currentText()
        self.kind.blockSignals(True)
        self.kind.clear()
        try:
            self.types=lib.parse(self.editor.toPlainText())
            self.kind.addItems(list(self.types))
            self.kind.setCurrentText(old)
        except ValueError as exc:
            self.types={}
            self.status.setText(str(exc))
        finally:self.kind.blockSignals(False)
        self.render()

    def render(self):
        self.bind.setEnabled(False)
        self.preview.clear()
        t=self.types.get(self.kind.currentText())
        if not t:return
        self.preview.setPlainText(t.code())
        self.status.setText(f"{t.size} bytes · choose a compatible target to apply.")
        if self.target.currentText():
            try:
                result=lib.apply(self.raw,t.snapshot(self.target.currentText()))
                self.preview.setPlainText(result.text)
                self.bind.setEnabled(True)
                self.status.setText(f"{t.size} bytes · preview only. Apply replaces the function’s shared snapshot. Save library separately.")
            except ValueError as exc:self.status.setText(str(exc))

    def infer(self):
        try:
            if not self.raw:raise ValueError("Select a function first.")
            addition=lib.infer(self.raw,self.target.currentText())
            text=self.editor.toPlainText().strip()+"\n\n"+addition
            lib.parse(text)
            self.editor.setPlainText(text)
            self.kind.setCurrentText(addition.split()[1])
        except ValueError as exc:self.status.setText(str(exc))

    def read(self,path):
        try:
            with path.open("rb") as f:text=f.read(32772).decode("utf-8-sig")
            lib.parse(text)
            self.editor.setPlainText(text)
        except (ValueError,OSError) as exc:self.status.setText(str(exc))

    def load_file(self):
        name,_=QFileDialog.getOpenFileName(self,"Replace editor from file","","Library (*.types)")
        if name:self.read(Path(name))

    def save(self,checked=False,path=None):
        try:
            text=self.editor.toPlainText()
            lib.parse(text)
            atomic_write(path or library_path(),text.encode())
            self.status.setText("Saved · "+str(path or library_path()))
        except (ValueError,OSError) as exc:self.status.setText(str(exc))

    def export(self):
        name,_=QFileDialog.getSaveFileName(self,"Export definitions","library.types","Library (*.types)")
        if name and name.lower().endswith(".types"):self.save(path=Path(name))

    def commit(self,detach=False):
        if self.va is None or self.w.focus!=self.va:return
        store=self.w.annotations
        values=store.structures.get(self.va,{}).copy()
        if detach:values.pop("shared",None)
        else:
            t=self.types.get(self.kind.currentText())
            if not t or not self.bind.isEnabled():return
            values["shared"]=t.snapshot(self.target.currentText())
        if values:store.structures[self.va]=values
        else:store.structures.pop(self.va,None)
        try:store.save()
        except OSError as exc:
            self.status.setText(str(exc))
            return
        self.w.tools.reload_notes()
        self.accept()

