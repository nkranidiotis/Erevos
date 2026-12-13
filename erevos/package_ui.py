"""Android package evidence and standalone reports."""
from collections import Counter
from dataclasses import asdict
from html import escape
import json
from pathlib import Path
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (QWidget,QHBoxLayout,QVBoxLayout,QLineEdit,QComboBox,
                             QApplication,QFileDialog,QMessageBox)
from .research_panel import EvidenceTable,text,button
from .session import atomic_write
from .report import _table
from .intelligence import android

SCOPE="Static declarations and DEX references only. Permissions may not be granted. A string does not confirm a connection."


def report(package,fmt):
    if fmt=="json":
        return json.dumps(dict(schema="erevos.apk.v1",intelligence=android(package),scope=SCOPE,columns=["group","item","value","source"],
                               **asdict(package)),ensure_ascii=False,indent=2).encode()
    return ("""<!doctype html><meta charset="utf-8"><title>EREVOS Android</title>
<style>body{font:15px system-ui;color:#dcebed;background:#101e29;margin:3%}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px;overflow-wrap:anywhere;border-bottom:1px solid #335360}
th,h1{color:#8ce4ce}</style>""" + f"<h1>Android · {escape(package.package)}</h1><p>{package.sha256}</p><p>{SCOPE}</p>"
            + "".join(f"<p>{escape(w)}</p>" for w in package.warnings)
            + "<h2>Behavior intelligence</h2>"+_table(("Basis","Category","Interpretation","Review next"),android(package))
            + _table(("Group","Item","Value","Source"),package.rows)).encode()


class PackageView(QWidget):
    def __init__(self,w):
        super().__init__()
        self.w=w
        self.data=w.image
        v=QVBoxLayout(self)
        v.setContentsMargins(18,12,18,14)
        title=text("ANDROID   /   "+self.data.package)
        title.setStyleSheet("font-weight:600;font-size:19px;color:#99ddd4")
        title.setWordWrap(True)
        v.addWidget(title)
        digest=text("SHA-256    "+self.data.sha256)
        digest.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        v.addWidget(digest)
        self.intelligence=android(self.data)
        counts=Counter(r[0] for r in self.data.rows)
        summary=QHBoxLayout()
        for key in ("Permissions","Components","DEX","Network","Native","Classes","Methods"):
            b=button(f"{key}    {counts[key]}",lambda checked=False,k=key:self.select(k))
            b.setEnabled(bool(counts[key]))
            summary.addWidget(b)
        v.addLayout(summary)
        note=text(self.intelligence[0][2]+"   ·   "+SCOPE)
        note.setWordWrap(True)
        note.setStyleSheet("color:#a6c8d6;padding:6px")
        v.addWidget(note)
        if self.data.warnings:
            warning=text("Partial inventory    /    "+"  ·  ".join(self.data.warnings)[:300])
            warning.setToolTip("\n".join(self.data.warnings))
            warning.setWordWrap(True)
            warning.setStyleSheet("color:#f2c371")
            v.addWidget(warning)
        controls=QHBoxLayout()
        self.mode=QComboBox()
        self.mode.addItems(["All evidence","Intelligence",*counts])
        self.query=QLineEdit()
        self.query.setClearButtonEnabled(True)
        self.query.setPlaceholderText("Find permissions, components, class names, methods or URLs…")
        self.count=text()
        for item in (self.mode,self.query,self.count,button("Copy value",self.copy),
                     button("Export JSON…",lambda:self.save("json"))):
            controls.addWidget(item)
        v.addLayout(controls)
        self.table=EvidenceTable(["Group","Item","Value","Source / declaration"],(158,320,460))
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        v.addWidget(self.table)
        self.query.textChanged.connect(self.refresh)
        self.mode.currentTextChanged.connect(self.refresh)
        self.table.itemDoubleClicked.connect(self.activate)
        self.refresh()

    def activate(self,item,column):
        if item.text(0)=="Native" and self.w.desktop:
            self.w.desktop.library(self.w,item.text(2))
        elif item.text(0) in ("DEX","Classes","Methods"):
            self.w._managed()
        else:
            self.copy()

    def select(self,key):
        self.query.clear()
        self.mode.setCurrentText(key)

    def refresh(self,*_):
        self.table.clear()
        key=self.mode.currentText()
        q=self.query.text().casefold().strip()
        n=0
        for row in (self.intelligence if key=="Intelligence" else self.data.rows):
            if key!="All evidence" and row[0]!=key or q and q not in " ".join(row).casefold():
                continue
            n+=1
            if n<=1500:
                item=self.table.row(*row)
                if row[0]=="Native":item.setToolTip(2,"Double-click to open ELF in a new tab")
                item.setForeground(0,QColor("#f2c371" if row[0] in ("Permissions","Network") else "#84dcc6"))
        self.count.setText(f"{n:,} matches"+(" · first 1,500" if n>1500 else ""))
        self.table.setCurrentItem(self.table.topLevelItem(0))

    def copy(self):
        item=self.table.currentItem()
        if item:
            QApplication.clipboard().setText(item.text(2))
            self.w._message("Value copied.")

    def save(self,fmt):
        path,_=QFileDialog.getSaveFileName(self,"Export Android report",f"Android-report.{fmt}",f"{fmt.upper()} (*.{fmt})")
        if not path:
            return
        try:
            if Path(path).suffix.lower()!="."+fmt or Path(path).resolve()==Path(self.w.file_path).resolve():
                raise ValueError(f"Choose a separate .{fmt} file.")
            atomic_write(path,report(self.data,fmt))
            self.w._message("Android report saved.")
        except (ValueError,OSError) as exc:
            QMessageBox.warning(self,"Export failed",str(exc))

