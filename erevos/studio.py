"""Tabbed shell around independent static-analysis workbenches."""
from pathlib import Path
from PyQt6.QtCore import Qt, QStandardPaths, QByteArray, QTimer
from PyQt6.QtWidgets import (QTabBar,QMainWindow,QTabWidget,QPushButton,QWidget,QHBoxLayout,
                             QFileDialog,QMessageBox,QLabel)
from .workspace import Workbench, QSS, OPEN_FILTER
from . import project, __version__
from .chrome import icon


class Desktop(QMainWindow):
    def __init__(self,session_path=None):
        super().__init__()
        self.session=Path(session_path or Path(QStandardPaths.writableLocation(
            QStandardPaths.StandardLocation.AppLocalDataLocation))/"last.erevos")
        self.project_path=None
        self.modified=False
        self.resize(1500,950)
        self.setStyleSheet(QSS)
        self.tabs=QTabWidget()
        self.tabs.setObjectName("Documents")
        self.tabs.tabBar().setObjectName("Files")
        self.tabs.setElideMode(Qt.TextElideMode.ElideMiddle)
        self.tabs.setMovable(True)
        self.tabs.setTabsClosable(False)
        self.tabs.setDocumentMode(False)
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(self.activate)
        self.setCentralWidget(self.tabs)
        corner=QWidget()
        layout=QHBoxLayout(corner)
        layout.setContentsMargins(6,1,6,1)
        self.title=QLabel()
        self.title.setTextFormat(Qt.TextFormat.PlainText)
        self.title.setMaximumWidth(185)
        self.title.setStyleSheet("color:#84dcc6;padding-right:10px")
        layout.addWidget(self.title)
        for label,callback,glyph in (("Open file",self.open_files,"plus"),("Open project",self.choose,"open"),("Save project",self.save,"save")):
            button=QPushButton(" "+label)
            button.setObjectName("Quiet")
            button.setIcon(icon(glyph))
            button.clicked.connect(callback)
            layout.addWidget(button)
        self.tabs.setCornerWidget(corner)
        self.timer=QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.checkpoint)
        self.blank()
        self.caption()

    def windows(self):
        return [self.tabs.widget(i) for i in range(self.tabs.count())]

    def blank(self):
        w=Workbench(self)
        self.setWindowIcon(w.windowIcon())
        menu=w.file_menu
        before=menu.actions()[1]
        for label,callback,key in (
            ("Open project…",self.choose,"Ctrl+Alt+O"),
            ("Save project",self.save,"Ctrl+S"),
            ("Save project as…",lambda:self.save(True),"Ctrl+Shift+S"),
            ("Close tab",lambda:self.close_tab(self.tabs.currentIndex()),"Ctrl+W")):
            menu.insertAction(before,w._action(label,callback,key))
        menu.insertSeparator(before)
        i=self.tabs.addTab(w,"Start")
        close=QPushButton()
        close.setObjectName("PaneZoom")
        close.setFixedSize(20,20)
        close.setIcon(icon("close"))
        close.setToolTip("Close tab    Ctrl+W")
        close.setAccessibleName("Close tab")
        close.clicked.connect(lambda:self.close_tab(self.tabs.indexOf(w)))
        self.tabs.tabBar().setTabButton(i,QTabBar.ButtonPosition.RightSide,close)
        return w

    def caption(self):
        name=self.project_path.name if self.project_path else "Workspace"
        self.title.setText(("* " if self.modified else "")+name[:40])
        self.setWindowTitle(f"EREVOS {__version__}  ·  {name}  /  {self.tabs.tabText(self.tabs.currentIndex())}")

    def activate(self,index):
        for i,w in enumerate(self.windows()):
            for dialog in w.tools.floats.values():
                dialog.setVisible(i==index)
        self.caption()

    def dirty(self):
        self.modified=True
        self.caption()
        self.timer.start(1200)

    def checkpoint(self):
        if any(w.jobs.jobs for w in self.windows()):
            self.timer.start(1200)
            return
        try:
            project.save(self,self.session)
            return True
        except (ValueError,OSError) as exc:
            self.tabs.currentWidget()._message(f"Session save failed · {exc}")
            return False

    def start(self,args):
        if args:
            self.open_paths(args)
        elif self.session.is_file():
            self.restore(self.session)

    def open_files(self):
        paths,_=QFileDialog.getOpenFileNames(self,"Open binaries", "",OPEN_FILTER)
        self.open_paths(paths)

    def open_paths(self,paths):
        for path in paths:
            path=Path(path).absolute()
            if path.suffix.lower()==".erevos":
                self.restore(path)
                continue
            existing=next((w for w in self.windows() if w.file_path and not getattr(w,"member",None) and Path(w.file_path)==path),None)
            if existing:
                self.tabs.setCurrentWidget(existing)
                continue
            if self.tabs.count()>=project.MAX_TABS:
                QMessageBox.information(self,"Workspace","Up to 12 tabs per workspace.")
                return
            self.add(path)
            self.dirty()

    def library(self,owner,name):
        for w in self.windows():
            if w.file_path==owner.file_path and getattr(w,"member",None)==name:
                self.tabs.setCurrentWidget(w)
                return
        if self.tabs.count()>=project.MAX_TABS:
            owner._message("Close a tab first.")
            return
        self.add(owner.file_path,member=name,digest=owner.image.sha256)
        self.dirty()

    def add(self,path,state=None,member=None,digest=None):
        w=self.tabs.currentWidget()
        if not w or w.file_path:
            w=self.blank()
        w.pending=state
        self.tabs.setCurrentWidget(w)
        i=self.tabs.indexOf(w)
        self.tabs.setTabText(i,Path(path).name.replace("&","&&"))
        self.tabs.setTabToolTip(i,str(path))
        self.caption()
        w.load(str(path),member,digest)

    def failed(self,w,error):
        self.tabs.setTabText(self.tabs.indexOf(w),"! "+Path(w.file_path).name)
        if not hasattr(w,"retry"):
            w.problem=QLabel()
            w.problem.setTextFormat(Qt.TextFormat.PlainText)
            w.problem.setWordWrap(True)
            w.problem.setStyleSheet("color:#f2c371;padding:8px")
            w.retry=QPushButton("Locate binary…")
            w.welcome.layout().insertWidget(1,w.problem)
            w.welcome.layout().insertWidget(2,w.retry)
            w.retry.clicked.connect(lambda:self.locate(w))
        w.problem.setText(str(error))
        w.problem.show()
        w.retry.show()
        w.retry.setEnabled(True)

    def locate(self,w):
        path,_=QFileDialog.getOpenFileName(self,"Locate original binary","",OPEN_FILTER)
        if path:
            w.retry.setEnabled(False)
            w.load(path)

    def loaded(self,w):
        i=self.tabs.indexOf(w)
        if hasattr(w,"retry"):
            w.problem.hide()
            w.retry.hide()
        self.tabs.setTabIcon(i,icon("code","#6edac6"))
        self.tabs.setTabText(i,w.image.name.replace("&","&&"))
        self.tabs.setTabToolTip(i,w.file_path)
        if w.pending:
            project.apply(w,w.pending)
            w.pending=None
        self.caption()

    def choose(self):
        path,_=QFileDialog.getOpenFileName(self,"Open project","","EREVOS (*.erevos)")
        if path:
            self.restore(Path(path))

    def ready(self):
        if getattr(self,"researcher",None) and self.researcher.jobs.jobs:
            self.tabs.currentWidget()._message("Cancel the batch and wait for the current item to finish.")
            return False
        if any(w.jobs.jobs for w in self.windows()):
            self.tabs.currentWidget()._message("Analysis in progress. Try again when it finishes.")
            return False
        return True

    def confirm(self):
        if not self.modified:
            return True
        B=QMessageBox.StandardButton
        choice=QMessageBox.question(self,"Save workspace?","Save your changes before replacing these tabs?",
                                    B.Save|B.Discard|B.Cancel,B.Save)
        return choice==B.Discard or (choice==B.Save and self.save())

    def restore(self,path):
        if not self.ready():
            return False
        try:
            data=project.read(path)
        except (OSError,ValueError) as exc:
            QMessageBox.warning(self,"Cannot open workspace",str(exc))
            return False
        if not self.confirm():
            return False
        self.timer.stop()
        if getattr(self,"researcher",None):
            self.researcher.stop()
        for w in self.windows():
            self.remove(w)
        self.project_path=None if path==self.session else Path(path)
        self.modified=False
        self.restoreGeometry(QByteArray.fromHex(data["geometry"].encode()))
        for doc in data["tabs"]:
            self.add(doc["path"],doc)
        if not self.tabs.count():
            self.blank()
        self.tabs.setCurrentIndex(data["active"])
        self.caption()
        return True

    def save(self,save_as=False):
        if not self.ready():
            return False
        path=self.project_path
        if save_as or not path:
            name,_=QFileDialog.getSaveFileName(self,"Save workspace","Research.erevos","EREVOS (*.erevos)")
            if not name:
                return False
            path=Path(name)
            if path.suffix.lower()!=".erevos":
                path=Path(name+".erevos")
                if path.exists():
                    QMessageBox.warning(self,"Save workspace","Choose a unique project filename.")
                    return False
        try:
            project.save(self,path)
        except (OSError,ValueError) as exc:
            QMessageBox.warning(self,"Save workspace",str(exc))
            return False
        self.project_path=path
        self.modified=False
        self.caption()
        self.tabs.currentWidget()._message(f"Saved {path}")
        return True

    def remove(self,w):
        for key in list(w.tools.floats):
            w.tools.dock(key)
        self.tabs.removeTab(self.tabs.indexOf(w))
        w.deleteLater()

    def close_tab(self,i):
        if self.ready() and self.confirm():
            self.remove(self.tabs.widget(i))
            if not self.tabs.count():
                self.blank()
                self.project_path=None
            self.timer.start(1200)

    def closeEvent(self,event):
        if not self.ready() or (self.project_path and not self.confirm()):
            event.ignore()
            return
        if not self.checkpoint():
            if QMessageBox.question(self,"Session save failed","Close without saving the session?")!=QMessageBox.StandardButton.Yes:
                event.ignore()
                return
        self.timer.stop()
        if getattr(self,"researcher",None):
            self.researcher.stop()
        for w in self.windows():
            for key in list(w.tools.floats):
                w.tools.dock(key)
        super().closeEvent(event)

