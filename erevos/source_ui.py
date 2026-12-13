"""Searchable read-only managed source viewer."""
import re
from pathlib import Path
from functools import partial
from PyQt6.QtWidgets import (QDialog,QVBoxLayout,QHBoxLayout,QLineEdit,QPlainTextEdit,
                             QComboBox,QFileDialog,QSplitter,QListWidget)
from PyQt6.QtGui import QFont,QTextCursor
from .research_panel import button,text
from .managed import source,Package
from .session import atomic_write


class SourceView(QDialog):
    def __init__(self,w):
        super().__init__(w)
        self.w=w
        self.java=isinstance(w.image,Package)
        self.ext="java" if self.java else "cs"
        self.setWindowTitle("EREVOS   /   "+("Java · JADX" if self.java else "C# · ILSpy"))
        self.resize(1140,740)
        layout=QVBoxLayout(self)
        controls=QHBoxLayout()
        layout.addLayout(controls)
        self.units=QComboBox()
        if self.java:
            self.units.addItems([r[1] for r in w.image.rows if r[0]=="DEX"])
        else:
            self.units.addItem(w.image.name)
        self.query=QLineEdit()
        self.query.setPlaceholderText("Find class, method or text…")
        self.query.returnPressed.connect(self.find)
        self.save=button("Save source…",self.export)
        self.retry=button("Decompile",self.start)
        for obj in (self.units,self.retry,self.query,button("Find next",self.find),self.save):
            controls.addWidget(obj)
        split=QSplitter()
        layout.addWidget(split)
        self.symbols=QListWidget()
        self.code=QPlainTextEdit()
        self.code.setReadOnly(True)
        self.code.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.code.setFont(QFont("Consolas",11))
        split.addWidget(self.symbols)
        split.addWidget(self.code)
        split.setSizes([255,845])
        self.status=text()
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        self.symbols.currentRowChanged.connect(self.jump)
        self.units.currentIndexChanged.connect(self.start)
        self.start()

    def start(self,*_):
        self.symbols.clear()
        self.code.clear()
        self.offsets=[]
        self.status.setText("Reading metadata and reconstructing source locally…")
        for b in (self.units,self.save,self.retry):b.setEnabled(False)
        self.w.jobs.start(partial(source,self.w.image,self.w.file_path,self.units.currentText()),self.loaded)

    def loaded(self,code,error):
        self.retry.setEnabled(True)
        self.units.setEnabled(True)
        if error:
            self.status.setText(error)
            return
        self.code.setPlainText(code)
        for n,line in enumerate(code.split("\n")):
            m=re.search(r"\b(?:class|interface|enum|struct|record)\s+([\w$]+)",line[:512])
            fn=re.match(r"^\s*(?:(?:public|private|internal|protected|static|final|sealed|virtual|override|async|abstract)\s+)+(?:[\w.$<>\[\],?]+\s+)?([\w$]+)\s*\(",line[:512])
            if m or fn:
                self.offsets.append(n)
                self.symbols.addItem(("    " if not m else "")+(m or fn)[1])
                if len(self.offsets)>=4000:break
        self.status.setText("Reconstructed source · verify generated code against metadata. "+
                            ("Output limited." if "Output limit reached" in code else ""))
        self.save.setEnabled(True)

    def jump(self,n):
        if 0<=n<len(self.offsets):
            self.code.setTextCursor(QTextCursor(self.code.document().findBlockByNumber(self.offsets[n])))
            self.code.centerCursor()

    def find(self):
        value=self.query.text().strip()
        if value and not self.code.find(value):
            self.code.moveCursor(QTextCursor.MoveOperation.Start)
            if not self.code.find(value):self.status.setText("No matches.")

    def export(self):
        name,_=QFileDialog.getSaveFileName(self,"Save reconstructed source","Recovered."+self.ext,"Source (*."+self.ext+")")
        if not name:return
        try:
            if Path(name).resolve()==Path(self.w.file_path).resolve() or Path(name).suffix.lower()!="."+self.ext:
                raise ValueError("Select a separate source file.")
            atomic_write(name,self.code.toPlainText().encode())
            self.status.setText("Saved "+name)
        except (ValueError,OSError) as exc:self.status.setText(str(exc))

