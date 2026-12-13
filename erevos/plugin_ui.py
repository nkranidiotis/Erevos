"""Local script library and query editor for one analysis tab."""
import json
from functools import partial
from pathlib import Path
from threading import Event

from PyQt6.QtCore import Qt,QStandardPaths,pyqtSignal

from PyQt6.QtWidgets import (QApplication,QDialog,QFileDialog,QHBoxLayout,QLineEdit,
    QMessageBox,QPlainTextEdit,QSplitter,QTabWidget,QTreeWidget,QTreeWidgetItem,
    QVBoxLayout,QWidget)
from . import plugins
from .research_panel import button,text,ROLE
from .session import atomic_write
from .theme import ASSETS


def row(*items):
    layout=QHBoxLayout()
    for item in items:layout.addWidget(item)
    return layout


def library_path():
    root=QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppLocalDataLocation)
    return Path(root)/"plugins"


def tree(columns):
    view=QTreeWidget()
    view.setHeaderLabels(columns)
    view.setAlternatingRowColors(True)
    view.setUniformRowHeights(True)
    return view


class Editor(QPlainTextEdit):
    requested=pyqtSignal()

    def keyPressEvent(self,event):
        if (event.key() in (Qt.Key.Key_Return,Qt.Key.Key_Enter)
                and event.modifiers()==Qt.KeyboardModifier.ControlModifier):
            self.requested.emit()
            event.accept()
            return
        super().keyPressEvent(event)


class Studio(QDialog):
    def __init__(self,w):
        super().__init__(w)
        self.w=w
        self.image=w.image
        self.generation=w.load_generation
        self.cancel=Event()
        self.result=None
        self.setWindowTitle("EREVOS   /   Plugins and scripting")
        self.resize(1160,735)
        main=QVBoxLayout(self)
        heading=text("QUERY STUDIO    /    "+w.image.name)
        heading.setStyleSheet("color:#91ded0;font-weight:600;font-size:16px;padding:5px")
        self.open_button=button("Open SQL…",self.open_sql)
        main.addLayout(row(heading,self.open_button,button("Save plugin…",self.save_script),
                           button("Reload library",self.refresh)))
        split=QSplitter()
        main.addWidget(split)
        left=QTabWidget()
        self.library=tree(["Saved queries"])
        self.schema=tree(["Tables and columns"])
        left.addTab(self.library,"Plugins")
        left.addTab(self.schema,"Schema")
        for table,cols in plugins.SCHEMA.items():
            parent=QTreeWidgetItem(self.schema,[table])
            for col in cols.split():QTreeWidgetItem(parent,[col])
        self.schema.itemDoubleClicked.connect(self.insert)
        self.library.itemActivated.connect(self.load_item)
        split.addWidget(left)
        right=QWidget()
        panel=QVBoxLayout(right)
        panel.setContentsMargins(0,0,0,0)
        self.title=text()
        self.title.setWordWrap(True)
        panel.addWidget(self.title)
        work=QSplitter(Qt.Orientation.Vertical)
        self.editor=Editor()
        self.editor.setPlaceholderText("SELECT name, format, arch FROM sample")
        self.editor.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        self.editor.setTabStopDistance(32)
        work.addWidget(self.editor)
        bottom=QWidget()
        results=QVBoxLayout(bottom)
        results.setContentsMargins(0,0,0,0)
        self.term=QLineEdit()
        self.term.setMaxLength(256)
        self.term.setClearButtonEnabled(True)
        self.term.setPlaceholderText("Filter value bound to :term")
        self.run_button=button("Run   Ctrl+Enter",self.run)
        self.run_button.setStyleSheet("background:#20605b;color:white;padding:6px 12px")
        self.stop=button("Stop",self.cancel.set)
        self.stop.setEnabled(False)
        self.copy=button("Copy row",self.copy_row)
        self.save=button("Export JSON…",self.export)
        results.addLayout(row(self.term,self.run_button,self.stop,self.copy,self.save))
        self.table=tree(["Results"])
        self.table.setRootIsDecorated(False)
        self.table.itemActivated.connect(self.jump)
        results.addWidget(self.table)
        work.addWidget(bottom)
        panel.addWidget(work)
        split.addWidget(right)
        split.setSizes([255,885])
        work.setSizes([185,410])
        self.status=text()
        self.status.setWordWrap(True)
        main.addWidget(self.status)
        for b in self.findChildren(type(self.run_button)):b.setAutoDefault(False)
        self.editor.requested.connect(self.run)
        self.term.returnPressed.connect(self.run)
        self.term.textChanged.connect(self.changed)
        self.editor.textChanged.connect(self.changed)
        self.refresh()
        self.load_path(ASSETS/"plugins"/"Sample overview.sql")

    def refresh(self):
        self.library.clear()
        for caption,folder in (("Built-in",ASSETS/"plugins"),("My plugins",library_path())):
            parent=QTreeWidgetItem(self.library,[caption])
            for p in sorted(folder.glob("*.sql"))[:200]:
                item=QTreeWidgetItem(parent,[p.stem])
                item.setData(0,ROLE,str(p))
            parent.setExpanded(True)

    def insert(self,item,*_):
        if item.parent():self.editor.insertPlainText(item.text(0))

    def load_item(self,item,*_):
        path=item.data(0,ROLE)
        if path:self.load_path(Path(path))

    def open_sql(self):
        path,_=QFileDialog.getOpenFileName(self,"Open script","","SQL scripts (*.sql)")
        if path:self.load_path(Path(path))

    def load_path(self,path):
        if self.editor.document().isModified():
            if QMessageBox.question(self,"Unsaved query","Discard editor changes?")!=QMessageBox.StandardButton.Yes:return
        try:sql=plugins.read_script(path)
        except (ValueError,OSError) as exc:
            self.status.setText(str(exc))
            return
        self.editor.setPlainText(sql)
        self.editor.document().setModified(False)
        self.title.setText(path.stem+"    /    Read-only SQL")
        self.term.clear()
        self.clear()
        self.status.setText("Double-click a plugin to load it. Run executes only the displayed query.")

    def save_script(self):
        try:
            root=library_path()
            root.mkdir(parents=True,exist_ok=True)
            name,_=QFileDialog.getSaveFileName(self,"Save plugin in your library",str(root/"My query.sql"),"SQL scripts (*.sql)")
            if not name:return
            path=Path(name)
            data=self.editor.toPlainText().encode()
            if not data.strip() or len(data)>plugins.MAX_SQL:raise ValueError("Enter a query of up to 16 KiB.")
            if path.suffix.lower()!=".sql" or path.resolve().parent!=root.resolve():
                raise ValueError(f"Choose a .sql file under {root}")
            atomic_write(path,data)
            self.editor.document().setModified(False)
            self.title.setText(path.stem+"    /    My plugins")
            self.refresh()
            self.status.setText(f"Saved {path}")
        except (OSError,ValueError) as exc:self.status.setText(str(exc))

    def changed(self):
        if self.result:
            self.clear()
            self.status.setText("Query changed. Run again to update results.")

    def clear(self):
        self.table.clear()
        self.result=None
        self.copy.setEnabled(False)
        self.save.setEnabled(False)

    def busy(self,flag):
        self.stop.setEnabled(flag)
        for control in (self.run_button,self.editor,self.term,self.library,self.schema):
            control.setEnabled(not flag)
        self.open_button.setEnabled(not flag)

    def run(self):
        if not self.run_button.isEnabled() or self.w.image is not self.image:return
        self.clear()
        self.busy(True)
        self.cancel.clear()
        self.status.setText("Reading the current analysis…")
        task=partial(plugins.query,plugins.capture(self.w),self.editor.toPlainText(),self.term.text(),self.cancel)
        self.w.jobs.start(task,self.done)

    def done(self,result,error):
        if self.w.load_generation!=self.generation or self.image is not self.w.image:return
        self.busy(False)
        if error or self.cancel.is_set():
            self.status.setText(error or "Cancelled.")
            return
        self.result=result
        cols=result["columns"]
        self.table.setColumnCount(len(cols))
        self.table.setHeaderLabels(cols)
        for idx,values in enumerate(result["rows"]):
            cells=[]
            for key,v in zip(cols,values):
                value=hex(v) if key.lower() in ("va","file_offset","target","function_va") and isinstance(v,int) else str(v) if v is not None else "—"
                cells.append(value if len(value)<=512 else value[:511]+"…")
            item=QTreeWidgetItem(self.table,cells)
            item.setData(0,ROLE,idx)
        for i in range(len(cols)-1):
            self.table.resizeColumnToContents(i)
            self.table.setColumnWidth(i,max(85,min(self.table.columnWidth(i),330)))
        self.table.setCurrentItem(self.table.topLevelItem(0))
        self.copy.setEnabled(bool(result["rows"]))
        self.save.setEnabled(True)
        tail="Partial results" if result["limited"] else "Query complete"
        if result["input_partial"]:tail+=" · partial input index"
        hint="Double-click a value result to filter Android evidence." if self.w.package_view else "Double-click va or file_offset results to navigate."
        self.status.setText(f"{len(result['rows']):,} rows    /    {tail}    /    {hint}")

    def copy_row(self):
        item=self.table.currentItem()
        if self.result and item:
            values=self.result["rows"][item.data(0,ROLE)]
            QApplication.clipboard().setText("\t".join("" if v is None else str(v) for v in values))

    def jump(self,item,*_):
        if not self.result or self.image is not self.w.image:return
        values=self.result["rows"][item.data(0,ROLE)]
        if self.w.package_view:
            data=dict(zip(self.result["columns"],values))
            if data.get("value") is None:return
            self.w.package_view.select("All evidence")
            self.w.package_view.query.setText(str(data["value"]))
        else:
            for key,v in zip(self.result["columns"],values):
                if not isinstance(v,int) or v<0:continue
                if key.lower()=="va" and self.image.offset(v) is not None:
                    self.w.go(v)
                    break
                if key.lower()=="file_offset" and v<len(self.image.data):
                    self.w._show_file(v)
                    break
            else:
                self.status.setText("Select a mapped integer column named va or file_offset.")
                return
        if self.w.desktop:self.w.desktop.tabs.setCurrentWidget(self.w)
        self.hide()

    def export(self):
        if not self.result:return
        path,_=QFileDialog.getSaveFileName(self,"Save query results","Erevos-query.json","JSON (*.json)")
        if not path:return
        try:
            if Path(path).suffix.lower()!=".json" or Path(path).resolve()==Path(self.w.file_path).resolve():
                raise ValueError("Choose a separate .json file.")
            atomic_write(path,json.dumps(self.result,ensure_ascii=False,indent=2).encode())
            self.status.setText(f"Saved {path}")
        except (OSError,ValueError) as exc:self.status.setText(str(exc))

    def reject(self):
        self.cancel.set()
        super().reject()

