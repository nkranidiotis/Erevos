"""Shared workbench controls. Icons are drawn at both standard and high DPI."""
from functools import lru_cache
from PyQt6.QtCore import Qt,QRect,QSize
from PyQt6.QtGui import QAction,QShortcut,QKeySequence,QIcon,QPixmap,QPainter,QColor
from PyQt6.QtGui import QPen,QPainterPath
from PyQt6.QtWidgets import (QDialog,QLineEdit,QFrame,QWidget,QLabel,QHBoxLayout,QVBoxLayout,
                             QPushButton,QSizePolicy,QPlainTextEdit,QTableView)
from .theme import skull

# 24-unit polylines, one or more strokes per symbol.
PATHS={
 "open":((2,18,2,5,9,5,12,8,21,8,21,11),(2,19,5,11,22,11,19,19,2,19)),
 "save":((4,3,17,3,21,7,21,21,4,21,4,3),(8,3,8,10,16,10,16,3),(8,21,8,14,17,14,17,21)),
 "plus":((5,12,19,12),(12,5,12,19)),
 "back":((10,5,3,12,10,19),(3,12,21,12)),
 "forward":((14,5,21,12,14,19),(3,12,21,12)),
 "go":((6,18,18,6,7,6),(18,6,18,17)),
 "find":((15,15,21,21),),
 "commands":((3,5,21,5,21,19,3,19,3,5),(7,9,10,12,7,15),(13,15,17,15)),
 "functions":((17,4,14,3,11,5,8,19,6,21,3,20),(5,10,15,10),(15,15,21,21),(21,15,15,21)),
 "diff":((8,3,8,16,4,12),(8,16,12,12),(16,21,16,8,12,12),(16,8,20,12)),
 "intel":((2,12,7,12,10,4,14,20,17,12,22,12),),
 "code":((7,6,1,12,7,18),(17,6,23,12,17,18),(14,4,10,20)),
 "symbols":((3,3,9,3,9,9,3,9,3,3),(15,15,21,15,21,21,15,21,15,15),(6,9,6,18,15,18),(15,3,21,3,21,9,15,9,15,3)),
 "listing":tuple(stroke for y in (5,12,19) for stroke in ((3,y,5,y),(9,y,21,y))),
 "expand":((9,4,4,4,4,9),(15,4,20,4,20,9),(4,15,4,20,9,20),(20,15,20,20,15,20)),
 "restore":((4,9,9,9,9,4),(15,4,15,9,20,9),(9,20,9,15,4,15),(15,20,15,15,20,15)),
 "export":((4,14,4,20,20,20,20,14),(12,15,12,3,7,8),(12,3,17,8)),
 "close":((6,6,18,18),(18,6,6,18)),
}


@lru_cache(maxsize=64)
def icon(key,color="#aabccc"):
    result=QIcon()
    path=QPainterPath()
    if key=="find":path.addEllipse(3,3,14,14)
    for stroke in PATHS[key]:
        path.moveTo(*stroke[:2])
        for i in range(2,len(stroke),2):path.lineTo(stroke[i],stroke[i+1])
    for scale in (1,2):
        pm=QPixmap(16*scale,16*scale)
        pm.fill(Qt.GlobalColor.transparent)
        p=QPainter(pm)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.scale(pm.width()/24,pm.height()/24)
        p.setPen(QPen(QColor(color),1.8,Qt.PenStyle.SolidLine,Qt.PenCapStyle.RoundCap,Qt.PenJoinStyle.RoundJoin))
        p.drawPath(path)
        p.end()
        pm.setDevicePixelRatio(scale)
        result.addPixmap(pm)
    return result


def styled(label,style):
    widget=QLabel(label)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setObjectName(style)
    return widget


class Landing(QWidget):
    def paintEvent(self,event):
        p=QPainter(self)
        p.setPen(QColor("#1c2936"))
        for y in range(10,self.height(),24):
            for x in range(10,self.width(),24):p.drawPoint(x,y)
        p.end()

    def __init__(self,w):
        super().__init__()
        outer=QVBoxLayout(self)
        outer.addStretch(3)
        card=QFrame()
        card.setObjectName("StartCard")
        card.setFixedWidth(724)
        shell=QVBoxLayout(card)
        shell.setContentsMargins(0,0,0,0)
        shell.setSpacing(0)
        top=QHBoxLayout()
        top.setContentsMargins(36,36,32,32)
        top.setSpacing(32)
        mark=skull(124)
        top.addWidget(mark)
        launch=QVBoxLayout()
        launch.setSpacing(10)
        launch.addWidget(styled("EREVOS    /    STATIC ANALYSIS","Overline"))
        launch.addWidget(styled("Open a sample","Hero"))
        launch.addWidget(styled("Drop files here or choose a binary to start an offline analysis.","Muted"))
        launch.addSpacing(9)
        actions=QHBoxLayout()
        actions.setSpacing(10)
        self.open_file=QPushButton("  Open file     Ctrl+O")
        self.open_file.setObjectName("Primary")
        self.open_file.setIcon(icon("open","#08231f"))
        self.open_file.clicked.connect(w.open_image)
        actions.addWidget(self.open_file)
        if w.desktop:
            project=QPushButton("  Open project")
            project.setIcon(icon("symbols"))
            project.clicked.connect(w.desktop.choose)
            actions.addWidget(project)
        actions.addStretch()
        launch.addLayout(actions)
        top.addLayout(launch,1)
        shell.addLayout(top)
        formats=styled("PE     /     ELF     /     Mach-O     /     .NET     /     APK     /     DEX","Formats")
        formats.setAlignment(Qt.AlignmentFlag.AlignCenter)
        shell.addWidget(formats)
        outer.addWidget(card,0,Qt.AlignmentFlag.AlignCenter)
        outer.addSpacing(14)
        note=styled("Local analysis only. Opening a sample does not run it.","Muted")
        outer.addWidget(note,0,Qt.AlignmentFlag.AlignCenter)
        outer.addStretch(4)


class Numbers(QWidget):
    def paintEvent(self,event):
        editor=self.parentWidget()
        p=QPainter(self)
        p.fillRect(event.rect(),QColor("#111b26"))
        p.setFont(editor.font())
        block=editor.firstVisibleBlock()
        current=editor.textCursor().blockNumber()
        while block.isValid():
            y=round(editor.blockBoundingGeometry(block).translated(editor.contentOffset()).top())
            if y>event.rect().bottom():break
            n=block.blockNumber()
            p.setPen(QColor("#70ddcd" if n==current else "#748798"))
            p.drawText(QRect(0,y,self.width()-7,editor.fontMetrics().height()),
                       Qt.AlignmentFlag.AlignRight|Qt.AlignmentFlag.AlignVCenter,str(n+1))
            block=block.next()
        p.end()


class CodeEditor(QPlainTextEdit):
    def __init__(self):
        super().__init__()
        self.gutter=Numbers(self)
        self.updateRequest.connect(lambda *_:self.gutter.update())
        self.cursorPositionChanged.connect(self.gutter.update)
        self.blockCountChanged.connect(self.fit)
        self.fit()

    def fit(self,*_):
        width=13+self.fontMetrics().horizontalAdvance("0")*max(2,len(str(self.blockCount())))
        self.setViewportMargins(width,0,0,0)
        area=self.contentsRect()
        self.gutter.setGeometry(area.x(),area.y(),width,area.height())

    def resizeEvent(self,event):
        super().resizeEvent(event)
        self.fit()


def pane_header(title,key,action):
    bar=QFrame()
    bar.setObjectName("PaneBar")
    row=QHBoxLayout(bar)
    row.setContentsMargins(8,1,3,1)
    row.setSpacing(6)
    badge=QLabel()
    badge.setPixmap(icon(key,"#71dccc").pixmap(16,16))
    row.addWidget(badge)
    title.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
    row.addWidget(title,1)
    expand=QPushButton()
    expand.setObjectName("PaneZoom")
    expand.setFixedSize(24,23)
    expand.setIcon(icon("expand"))
    expand.setToolTip("Maximize pane    F11")
    expand.setAccessibleName("Maximize "+title.text())
    expand.clicked.connect(action)
    row.addWidget(expand)
    return bar,expand


class ListingView(QTableView):
    """Prioritize complete instructions when the splitter is narrow."""
    compact=None
    auto_bytes=True

    def resizeEvent(self,event):
        super().resizeEvent(event)
        self.fit_columns()

    def fit_columns(self):
        narrow=self.width()<586
        if narrow==self.compact:return
        self.compact=narrow
        self.setColumnHidden(1,narrow and self.auto_bytes)
        self.setColumnWidth(0,115 if narrow else 146)
        self.setColumnWidth(2,238 if narrow else 252)


class PaneTitle(QLabel):
    def __init__(self,title):
        super().__init__(title)
        self.setTextFormat(Qt.TextFormat.PlainText)

    def paintEvent(self,event):
        painter=QPainter(self)
        label=self.fontMetrics().elidedText(self.text(),Qt.TextElideMode.ElideMiddle,max(0,self.width()-6))
        painter.drawText(self.rect().adjusted(2,0,-2,0),Qt.AlignmentFlag.AlignVCenter,label)
        painter.end()

class FindStrip(QFrame):
    def __init__(self,w):
        super().__init__()
        self.w=w
        self.setObjectName("PaneBar")
        row=QHBoxLayout(self)
        row.setContentsMargins(5,3,3,3)
        row.setSpacing(3)
        self.field=QLineEdit()
        self.field.setPlaceholderText("Address, instruction or reference")
        self.field.setAccessibleName("Find in listing")
        self.field.setClearButtonEnabled(True)
        self.count=styled("","Muted")
        self.field.setMinimumWidth(55)
        row.addWidget(self.field,1)
        row.addWidget(self.count)
        for name,hint,callback in (("back","Previous match    Shift+F3",lambda:self.step(-1)),
                                   ("forward","Next match    F3",lambda:self.step(1)),
                                   ("close","Close search    Esc",self.dismiss)):
            b=QPushButton()
            b.setObjectName("PaneZoom")
            b.setFixedSize(23,24)
            b.setIcon(icon(name))
            b.setAccessibleName(hint)
            b.setToolTip(hint)
            b.clicked.connect(callback)
            row.addWidget(b)
        shortcut=QShortcut(QKeySequence("Esc"),self)
        shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        shortcut.activated.connect(self.dismiss)
        self.hits=[]
        self.field.textChanged.connect(self.search)
        self.field.returnPressed.connect(lambda:self.step(1))
        self.hide()

    def dismiss(self):
        self.hide()
        self.w.listing.setFocus()

    def search(self):
        key=self.field.text().strip().casefold().removeprefix("0x")
        self.hits=[n for n,r in enumerate(self.w.model.rows)
                   if key in f"{r.va:x} {r.text} {r.reference}".casefold()] if key else []
        self.position=-1
        self.count.setText("No matches" if key else "")
        if self.hits:self.step(1)

    def step(self,delta):
        if not self.hits:return
        self.position=(self.position+delta)%len(self.hits)
        self.count.setText(f"{self.position+1} / {len(self.hits)}")
        self.w._focus_row(self.hits[self.position])


def shortcuts(w):
    from .research_panel import EvidenceTable
    dialog=QDialog(w)
    dialog.setWindowTitle("EREVOS   /   Keyboard shortcuts")
    dialog.resize(625,520)
    layout=QVBoxLayout(dialog)
    field=QLineEdit()
    field.setPlaceholderText("Search by command or key…")
    field.setClearButtonEnabled(True)
    layout.addWidget(field)
    table=EvidenceTable(["Command","Shortcut"],(375,))
    layout.addWidget(table)
    actions=sorted({(a.text().replace("&",""),a.shortcut().toString()) for a in w.findChildren(QAction)
                    if a.parent()==w and a.text() and not a.shortcut().isEmpty()})
    def refresh(value):
        table.clear()
        for name,key in actions:
            if value.casefold() in (name+" "+key).casefold():table.row(name,key)
    field.textChanged.connect(refresh)
    refresh("")
    layout.addWidget(styled("Use Ctrl+P to run a command or jump to a function.","Muted"))
    dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    dialog.open()
    field.setFocus()
    return dialog
