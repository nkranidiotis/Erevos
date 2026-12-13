"""Per-document navigation, annotation actions and detachable Qt panels."""
from PyQt6.QtCore import Qt, QEvent, QByteArray, QObject
from PyQt6.QtGui import QAction, QColor, QBrush
from PyQt6.QtWidgets import QDialog,QLineEdit,QVBoxLayout,QMenu,QApplication,QAbstractItemView
from .research_panel import EvidenceTable,ROLE,text
from .session import COLORS
from . import signatures


class Palette(QDialog):
    def __init__(self,w):
        super().__init__(w)
        self.w=w
        self.setWindowTitle("EREVOS   /   Command palette")
        self.resize(750,455)
        layout=QVBoxLayout(self)
        self.search=QLineEdit()
        self.search.setPlaceholderText("Find commands, bookmarks, functions, imports, strings or tabs…")
        self.search.installEventFilter(self)
        layout.addWidget(self.search)
        self.results=EvidenceTable(["Kind","Command or symbol","Shortcut / address"],(126,412))
        layout.addWidget(self.results)
        layout.addWidget(text("↑ ↓  Select     Enter  Open     Esc  Close     >  Commands only"))
        self.entries=[]
        def add(kind,label,detail,callback):
            self.entries.append((kind,label,detail,callback))
        for action in w.findChildren(QAction):
            if action.isEnabled() and action.text() and not action.menu() and action!=w.search_action:
                if action.parent()!=w:
                    continue
                add("Command",action.text().replace("&",""),action.shortcut().toString(),action.trigger)
        if w.desktop:
            for i in range(w.desktop.tabs.count()):
                add("Tab",w.desktop.tabs.tabText(i),"",lambda i=i:w.desktop.tabs.setCurrentIndex(i))
        if w.decoder:
            for section,entries in (
                ("Bookmark",w.annotations.bookmarks.items()),("Note",w.annotations.comments.items()),
                ("Function",w.decoder.names.items()),("Import",((a.va,a.label) for a in w.image.imports.values())),
                ("String",((s.va,s.text) for s in w.image.strings()))):
                for va,label in entries:
                    add(section,label[:220],f"0x{va:X}",lambda va=va:w.go(va))
        self.search.textChanged.connect(self.filter)
        self.search.returnPressed.connect(self.execute)
        self.results.itemActivated.connect(self.execute)
        self.filter("")
        self.search.setFocus()

    def filter(self,value):
        self.results.clear()
        cmd=value.lstrip().startswith(">")
        words=value.strip().lstrip(">").casefold().split()
        for i,(kind,label,detail,_) in enumerate(self.entries):
            if cmd and kind!="Command":
                continue
            hay=f"{kind} {label} {detail}".casefold()
            if all(word in hay for word in words):
                self.results.row(kind,label,detail).setData(0,ROLE,i)
                if self.results.topLevelItemCount()>=150:
                    break
        self.results.setCurrentItem(self.results.topLevelItem(0))

    def eventFilter(self,obj,event):
        if event.type()==QEvent.Type.KeyPress and event.key() in (Qt.Key.Key_Down,Qt.Key.Key_Up):
            i=self.results.indexOfTopLevelItem(self.results.currentItem())
            step=1 if event.key()==Qt.Key.Key_Down else -1
            item=self.results.topLevelItem(i+step)
            if item:
                self.results.setCurrentItem(item)
            return True
        return super().eventFilter(obj,event)

    def execute(self,*_):
        item=self.results.currentItem()
        if item:
            callback=self.entries[item.data(0,ROLE)][3]
            self.accept()
            callback()


class Floating(QDialog):
    def __init__(self,w,key,panel):
        super().__init__(w,Qt.WindowType.Window)
        self.w,self.key,self.panel=w,key,panel
        self.setWindowTitle(f"{key}   ·   {w.image.name}   /   EREVOS")
        self.setWindowFlags(self.windowFlags() | Qt.WindowType.WindowMaximizeButtonHint)
        self.resize(max(380,panel.width()),max(350,panel.height()))
        layout=QVBoxLayout(self)
        layout.setContentsMargins(0,0,0,0)
        layout.addWidget(panel)
        panel.show()

    def closeEvent(self,event):
        event.ignore()
        self.w.tools.dock(self.key)

    def reject(self):
        self.w.tools.dock(self.key)


class Tools(QObject):
    def __init__(self,w):
        super().__init__(w)
        self.w=w
        w.pseudo.viewport().installEventFilter(self)
        self.floats={}
        self.layout={}
        self.actions={}
        self.panels={"Symbols":(w.panes,0,w.panes.widget(0)),
                     "Inspector":(w.editors,1,w.editors.widget(1)),
                     "Research":(w.right,1,w.research)}
        self.undo=w._action("Undo annotation",lambda:self.step(False),"Ctrl+Z")
        self.redo=w._action("Redo annotation",lambda:self.step(True),"Ctrl+Y")
        self.book=w._action("Toggle bookmark",self.bookmark,"Ctrl+B")
        self.next=w._action("Next bookmark",self.next_mark,"F8")
        self.color=w._action("Function color…",self.pick_color,"Ctrl+Shift+K")
        w.edit_menu.addSeparator()
        w.edit_menu.addActions([self.undo,self.redo,self.book,self.next,self.color])
        w.view_menu.addSeparator()
        for key in self.panels:
            action=w._action("Detach "+key,lambda checked=False,key=key:self.toggle(key))
            self.actions[key]=action
            w.view_menu.addAction(action)
        self.reset=w._action("Reset layout",self.reset_layout)
        w.view_menu.addAction(self.reset)
        for obj in (w.listing,w.pseudo,w.symbols,w.bytes,w.lift,w.xrefs,w.cfg,w.type_info,w.code_tabs,
                    w.inspect,w.research.tabs,w.research.overview,w.research.triage,w.research.api,w.research.pe,w.research.flow,
                    w.research.intel,w.research.paths_table,w.research.behavior,w.research.yara,w.research.attack,w.research.compare,w.calls,w.graph):
            obj.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            obj.customContextMenuRequested.connect(lambda pos,obj=obj:self.context(obj,pos))
        self.refresh()

    def eventFilter(self,obj,event):
        if event.type()==QEvent.Type.MouseButtonDblClick and self.w.decoder:
            from .desk import jump_token
            from PyQt6.QtGui import QTextCursor
            w=self.w
            cur=w.pseudo.cursorForPosition(event.pos())
            cur.select(QTextCursor.SelectionType.WordUnderCursor)
            n=cur.blockNumber()
            if 0<=n<len(w.source.line_to_row):
                i=w.source.line_to_row[n]
                if 0<=i<len(w.model.rows) and jump_token(w,cur.selectedText(),w.model.rows[i]):
                    return True
        if event.type()==QEvent.Type.ToolTip and self.w.image:
            from PyQt6.QtWidgets import QToolTip
            from PyQt6.QtGui import QTextCursor
            from html import escape
            w=self.w
            cursor=w.pseudo.cursorForPosition(event.pos())
            cursor.select(QTextCursor.SelectionType.WordUnderCursor)
            token=cursor.selectedText()
            lines=w.source.line_to_row
            n=cursor.blockNumber()
            if 0<=n<len(lines) and 0<=lines[n]<len(w.model.rows):
                i=lines[n]
                row=w.model.rows[i]
                target=row.target if row.target is not None else row.va
                details=[f"0x{row.va:X}   {row.text}",
                         f"0x{target:X} · {len(w.decoder.inbound.get(target,()))} incoming references"]
                details.extend(f"{v} · {kind} · {reason}" for j,v,kind,reason in w.source.evidence
                               if j==i or (token and token==v))
                if row.va in w.annotations.comments:
                    details.append(w.annotations.comments[row.va])
                QToolTip.showText(event.globalPos(),"<br>".join(map(escape,details[:7])),obj)
                return True
        return super().eventFilter(obj,event)

    def context(self,obj,pos):
        w=self.w
        menu=QMenu(w)
        if obj==w.symbols:
            item=obj.itemAt(pos)
            if item:
                w._select_symbol(item,0)
        if obj==w.listing and obj.indexAt(pos).isValid():
            w._focus_row(obj.indexAt(pos).row())
        if obj==w.pseudo:
            cursor=obj.cursorForPosition(pos)
            n=cursor.blockNumber()
            if 0<=n<len(w.source.line_to_row):
                w._focus_row(w.source.line_to_row[n])
                from .desk import local_key,rename
                from PyQt6.QtGui import QTextCursor
                cursor.select(QTextCursor.SelectionType.WordUnderCursor)
                token=cursor.selectedText()
                key=local_key(w,token) if w.decoder and w.focus in w.decoder.names else None
                if key:
                    menu.addAction("Rename "+token+"…",lambda:rename(w,key,token))
                menu.addAction(w.explain_action)
                menu.addSeparator()
        if isinstance(obj,EvidenceTable):
            item=obj.itemAt(pos)
            if item:
                if obj == w.research.triage:
                    menu.addAction("Copy value",lambda:QApplication.clipboard().setText(item.text(2)))
                menu.addAction("Copy row",lambda:QApplication.clipboard().setText(
                    "\t".join(item.text(c) for c in range(obj.columnCount()))))
                if item.data(0,ROLE) is not None:
                    menu.addAction("Open evidence",lambda:obj._activated(item,0))
        else:
            menu.addActions([w.follow,w.copy_action,w.comment_action,self.book,self.color,w.rename_action,
                             w.prototype_action,w.layout_action,w.copy_code,w.functions_action])
        menu.addSeparator()
        for key,(_,_,panel) in self.panels.items():
            if panel is obj or panel.isAncestorOf(obj):
                menu.addAction(self.actions[key])
        menu.addAction(w.search_action)
        menu.exec(obj.mapToGlobal(pos))

    def refresh(self):
        w=self.w
        ann=w.annotations
        self.undo.setEnabled(bool(ann and ann.past))
        self.redo.setEnabled(bool(ann and ann.future))
        self.next.setEnabled(bool(ann and ann.bookmarks))
        self.book.setEnabled(w.current is not None)
        self.color.setEnabled(bool(w.decoder and w.focus in w.decoder.names))
        for action in self.actions.values():
            action.setEnabled(bool(w.image))
        self.reset.setEnabled(bool(w.image))

    def edited(self):
        self.refresh()
        self.w.model.notes=self.w.annotations
        self.w.listing.viewport().update()
        if self.w.desktop:
            self.w.desktop.dirty()

    def reload_notes(self):
        w=self.w
        w.decoder.names=w.original_names.copy()
        w.decoder.names.update({va:n for va,n in w.annotations.names.items() if va in w.original_names})
        w.image.prototype_edits={}
        for va,raw in w.annotations.prototypes.items():
            try:
                w.image.prototype_edits[va]=signatures.parse(raw,"function")
            except ValueError:
                continue
        w._fill_symbols()
        if w.focus is not None:
            current=w.current.va if w.current else None
            previous=w.inspect.currentIndex()
            w._replace_rows(w.decoder.listing(w.focus),w.focus)
            if current is not None:
                w.go(current,remember=False,show_pseudo=False)
            w.inspect.setCurrentIndex(previous)
        self.edited()

    def step(self,redo):
        try:
            if self.w.annotations.step(redo):
                self.reload_notes()
                self.w._message("Edit reapplied." if redo else "Edit undone.")
        except OSError as exc:
            self.w._message(str(exc))

    def bookmark(self):
        w=self.w
        if not w.current:
            return
        va=w.current.va
        marks=w.annotations.bookmarks
        if va in marks:
            del marks[va]
        else:
            marks[va]=w.annotations.comments.get(va,w.current.text)[:180]
        w._save_annotations()
        w._fill_symbols()

    def next_mark(self):
        w=self.w
        vas=sorted(w.annotations.bookmarks)
        if vas:
            current=w.current.va if w.current else -1
            w.go(next((va for va in vas if va>current),vas[0]))

    def pick_color(self):
        from PyQt6.QtWidgets import QInputDialog
        choice,ok=QInputDialog.getItem(self.w,"Function color","Review tag",[*COLORS,"Clear"],0,False)
        if ok:
            self.set_color(choice)

    def set_color(self,choice):
        w=self.w
        if choice in COLORS:
            w.annotations.colors[w.focus]=choice
        else:
            w.annotations.colors.pop(w.focus,None)
        w._save_annotations()
        w._fill_symbols()
        w.listing_title.setStyleSheet("color:"+COLORS.get(w.annotations.colors.get(w.focus),"#f0f0e2"))

    def toggle(self,key,geometry=None):
        self.w.restore_panes()
        if key in self.floats:
            return self.dock(key)
        splitter,_,panel=self.panels[key]
        self.layout[key]=splitter.sizes()
        dialog=Floating(self.w,key,panel)
        self.floats[key]=dialog
        self.actions[key].setText("Dock "+key)
        if geometry:
            dialog.restoreGeometry(QByteArray.fromHex(geometry.encode()))
        if self.w.isVisible():
            dialog.show()

    def dock(self,key):
        dialog=self.floats.pop(key,None)
        if not dialog:
            return
        splitter,index,panel=self.panels[key]
        splitter.insertWidget(index,panel)
        panel.show()
        splitter.setSizes(self.layout.pop(key))
        self.actions[key].setText("Detach "+key)
        dialog.hide()
        dialog.deleteLater()

    def reset_layout(self):
        self.w.restore_panes()
        for key in list(self.floats):
            self.dock(key)
        self.w.panes.setSizes([235,1190])
        self.w.editors.setSizes([660,480])
        self.w.right.setSizes([585,330])

    def palette(self):
        self.dialog=Palette(self.w)
        self.dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.dialog.open()

