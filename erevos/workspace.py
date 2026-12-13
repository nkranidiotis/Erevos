
"""The EREVOS desktop workbench and its synchronized views."""

from functools import partial
from pathlib import Path
import re

from PyQt6.QtCore import QAbstractTableModel, QModelIndex, QSize, QSignalBlocker, QStandardPaths, Qt
from PyQt6.QtGui import QAction, QColor, QFont, QIcon, QKeySequence, QTextCursor, QTextFormat
from PyQt6.QtWidgets import (
    QAbstractItemView, QApplication, QFileDialog, QFrame, QHBoxLayout, QInputDialog, QLineEdit, QMainWindow,
    QMenuBar, QMessageBox, QPlainTextEdit, QSizePolicy, QSplitter, QTabWidget, QTableView, QTextEdit, QToolBar,
    QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

from .analysis import Decoder, compare_images
from .fingerprints import build_index, match
from .function_ui import FunctionBrowser, DiffBrowser
from .naming import apply_aliases
from . import signatures, triage, apk
from .package_ui import PackageView
from .local_ai import Summary
from .objects import vtables
from .decompile import decompile, identifier
from .code_style import CodeStyle
from .pe import PEImage
from .native import open_native
from . import managed, layouts, paths
from .source_ui import SourceView
from .graph import FlowView
from .calls import CallView
from .insights import describe, entropy_rows
from .report import export_report
from .research import attack_candidates, scan
from .research_panel import EvidenceTable, ROLE, ResearchPanel, button, text
from .session import AnnotationStore, COLORS
from .tools_ui import Tools
from .tasks import Jobs
from .theme import ASSETS, MONO, QSS, skull
from .trace import Trace
from .chrome import icon,Landing,CodeEditor,pane_header,ListingView,PaneTitle,FindStrip,shortcuts

PE_FILTER = "Windows PE (*.exe *.dll *.sys *.ocx *.cpl *.scr *.efi);;All files (*)"
ADDRESS = re.compile(r"(?:(va|rva|file):\s*)?(?:0x)?([0-9a-f]{1,16})", re.IGNORECASE)


OPEN_FILTER = "Supported files (*.apk *.dex *.so *.elf *.dylib *.exe *.dll *.sys *.ocx *.cpl *.scr *.efi);;Android (*.apk *.dex);;Native (*.so *.dylib *.elf);;" + PE_FILTER


from .sdk import load as _analyze

def _compare_functions(reference, inventory, path):
    image = open_native(path)
    if reference.sha256 == image.sha256:
        candidate = inventory
    else:
        decoder = Decoder(image)
        decoder.index()
        candidate = build_index(decoder)
    signatures.prepare(image,candidate)
    return compare_images(reference,image), candidate, match(inventory,candidate), image


class ListingModel(QAbstractTableModel):
    HEADERS = ("Address", "Bytes", "Instruction", "Reference")

    def __init__(self, parent):
        super().__init__(parent)
        self.notes = self.decoder = None
        self.rows = ()
        self.unreached = frozenset()

    def replace(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return len(self.rows) if not parent.isValid() else 0

    def columnCount(self, parent=QModelIndex()):
        return len(self.HEADERS) if not parent.isValid() else 0

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.HEADERS[section]
        return None

    def data(self, index, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        column = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            star = "★ " if self.notes and row.va in self.notes.bookmarks else ""
            return (f"{star}{row.va:08X}",
                    row.raw.hex(" ").upper(), row.text, row.reference.rsplit("!", 1)[-1] if row.target is not None else row.reference)[column]
        if role == Qt.ItemDataRole.ToolTipRole:
            address = f"VA 0x{row.va:X} · File 0x{row.offset:X}"
            caution = "No path from entry in this local graph. Indirect edges may be missing." if index.row() in self.unreached else ""
            return "\n".join(filter(None, (address, row.raw.hex(" ").upper(), row.text, row.reference, row.pseudo, caution,
                self.notes.comments.get(row.va) if self.notes else "",
                f"{len(self.decoder.inbound.get(row.va,()))} incoming references" if self.decoder else "")))
        if role == Qt.ItemDataRole.ForegroundRole:
            if column == 0 and self.notes and row.va in self.notes.bookmarks:
                return QColor(COLORS["Amber"])
            if index.row() in self.unreached:
                return QColor("#8499a5")
            if column == 0:return QColor("#95b2ce")
            if column == 1:return QColor("#8b9cae")
            if column == 2 and row.flow=="call":return QColor("#efca89")
            if column == 2 and row.flow=="branch":return QColor("#ceb1ff")
            if column == 3 and row.reference:
                return QColor("#f0c983")
            if column == 2 and row.flow != "fallthrough":
                return QColor("#a0e3db")
        return None


class Workbench(QMainWindow):
    def __init__(self, desktop=None):
        super().__init__()
        self.desktop = desktop
        self.pending = self.file_path = self.compare_path = None
        self.setWindowTitle("EREVOS")
        self.setWindowIcon(QIcon(str(ASSETS / "erevos.ico")))
        self.resize(1450, 900)
        self.setMinimumSize(820, 550)
        self.setAcceptDrops(True)
        self.setStyleSheet(QSS)

        self.package_view = None
        self.image = None
        self.decoder = None
        self.annotations = None
        self.rows_by_address = {}
        self.function_nodes={}
        self.current = None
        self.focus = None
        self.history = []
        self.history_position = -1
        self.trace_position = -1
        self.load_generation = 0
        self.open_directory = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
        self.jobs = Jobs(self)

        shell = QWidget()
        self.setCentralWidget(shell)
        layout = QVBoxLayout(shell)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.maximized_pane=None
        self.zoom_buttons={}
        self.menu_strip=self._menubar()
        layout.addWidget(self._brandbar())
        self.main_toolbar = self._toolbar()
        layout.addWidget(self.main_toolbar)
        self.panes = self._panes()
        layout.addWidget(self.panes, 1)
        self.panes.hide()
        self.welcome=Landing(self)
        self.main_toolbar.hide()
        self.ai_button.hide()
        self.export.hide()
        layout.addWidget(self.welcome, 1)
        self.statusBar().showMessage("Open PE, ELF, Mach-O, APK or DEX to begin.")
        self.arch_status = text("STATIC   /   OFFLINE")
        self.address_status = text("")
        self.statusBar().addPermanentWidget(self.arch_status)
        self.statusBar().addPermanentWidget(self.address_status)
        self.tools = Tools(self)
        self._refresh_actions()

    def _auto_bytes(self,checked):
        self.listing.auto_bytes=checked
        self.listing.compact=None
        self.listing.fit_columns()

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if hasattr(self,"main_toolbar"):
            style=Qt.ToolButtonStyle.ToolButtonIconOnly if self.width()<1010 else Qt.ToolButtonStyle.ToolButtonTextBesideIcon
            for action in (self.diff_action,self.functions_action,self.intelligence_action,self.search_action):
                btn=self.main_toolbar.widgetForAction(action)
                if btn:btn.setToolButtonStyle(style)

    def zoom_current(self):
        if self.maximized_pane:
            self.restore_panes()
            return
        focus=QApplication.focusWidget()
        panel=next((p for p in self.zoom_buttons if focus and p.isAncestorOf(focus)),self.code_tabs.parentWidget())
        self.zoom(panel)

    def restore_panes(self):
        if self.maximized_pane is None:return
        pane=self.maximized_pane
        self.maximized_pane=None
        for panel in self.zoom_buttons:panel.show()
        self.right.show()
        self.editors.show()
        for splitter,sizes in self.original_sizes.items():splitter.setSizes(sizes)
        self.zoom_buttons[pane].setIcon(icon("expand"))
        self.zoom_buttons[pane].setToolTip("Maximize pane    F11")
        self.zoom_action.setText("Maximize or restore pane")

    def zoom(self,pane):
        if self.maximized_pane:
            self.restore_panes()
            return
        if not self.decoder:return
        if self.tools.floats:
            self._message("Dock detached panes first using View → Reset layout.")
            return
        self.original_sizes={s:s.sizes() for s in (self.panes,self.right,self.editors)}
        self.maximized_pane=pane
        for panel in self.zoom_buttons:panel.setVisible(panel is pane)
        self.right.setVisible(pane is not self.panes.widget(0))
        self.editors.setVisible(pane is not self.research)
        self.zoom_buttons[pane].setIcon(icon("restore"))
        self.zoom_buttons[pane].setToolTip("Restore workspace    F11")
        self.zoom_action.setText("Restore workspace")

    def _brandbar(self):
        bar = QFrame()
        bar.setObjectName("BrandBar")
        row = QHBoxLayout(bar)
        row.setContentsMargins(12, 4, 12, 4)
        row.setSpacing(9)
        row.addWidget(skull(29))
        brand = text("EREVOS")
        brand.setObjectName("Wordmark")
        row.addWidget(brand)
        self.menu_strip.setSizePolicy(QSizePolicy.Policy.Preferred,QSizePolicy.Policy.Fixed)
        row.addWidget(self.menu_strip)
        self.sample_name=text("")
        self.sample_name.setObjectName("SampleName")
        self.sample_name.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
        row.addWidget(self.sample_name,1)
        self.source_button = button("Decompile C#", self._managed)
        self.source_button.hide()
        row.addWidget(self.source_button)
        self.ai_button = button("External AI…", self._ai)
        row.addWidget(self.ai_button)
        self.export = button("Export report", self._export)
        self.export.setObjectName("Primary")
        self.export.setIcon(icon("export","#092923"))
        row.addWidget(self.export)
        return bar

    def _action(self, label, callback, shortcut=None):
        action = QAction(label, self)
        action.triggered.connect(callback)
        if shortcut:
            action.setShortcut(QKeySequence(shortcut))
        return action

    def _menubar(self):
        bar = QMenuBar()
        bar.setNativeMenuBar(False)
        file = self.file_menu = bar.addMenu("File")
        self.open_action = self._action("Open file…", self.open_image, "Ctrl+O")
        self.import_action = self._action("Import trace…", self._import_trace, "Ctrl+Shift+O")
        self.export_action = self._action("Export report…", self._export, "Ctrl+Shift+E")
        file.addActions([self.open_action, self.import_action, self.export_action])
        file.addSeparator()
        file.addAction(self._action("Exit", self.desktop.close if self.desktop else self.close, "Ctrl+Q"))

        edit = self.edit_menu = bar.addMenu("Edit")
        self.rename_action = self._action("Rename function…", self._rename, "F2")
        self.comment_action = self._action("Comment instruction…", self._comment, "Ctrl+M")
        self.copy_action = self._action("Copy instruction address", self._copy_address, "Ctrl+Shift+C")
        self.copy_code = self._action("Copy C-like function", self._copy_code, "Ctrl+Alt+C")
        self.layout_action = self._action("Edit structure fields…",lambda:layouts.edit(self),"Ctrl+Alt+T")
        edit.addAction(self.layout_action)
        from .type_ui import Library
        self.library_action=self._action("Shared type library…",lambda:Library(self).exec(),"Ctrl+Alt+L")
        edit.addAction(self.library_action)
        self.prototype_action = self._action("Edit prototype…", self._prototype, "Ctrl+T")
        edit.addActions([self.prototype_action, self.rename_action, self.comment_action, self.copy_action, self.copy_code])

        nav = bar.addMenu("Navigate")
        self.back = self._action("‹ Back", lambda: self._history_step(-1), "Alt+Left")
        self.forward = self._action("Forward ›", lambda: self._history_step(1), "Alt+Right")
        self.follow = self._action("Follow reference", self._follow, "Ctrl+Return")
        self.find = self._action("Find in listing…", self._find, "Ctrl+F")
        self.goto_action = self._action("Go to address", self._go_focus, "Ctrl+G")
        self.next_hit=self._action("Next match",lambda:self._match(1),"F3")
        self.prev_hit=self._action("Previous match",lambda:self._match(-1),"Shift+F3")
        nav.addActions([self.back,self.forward,self.follow,self.goto_action,self.find,self.next_hit,self.prev_hit])

        self.search_action = self._action("Commands", self._search_all, "Ctrl+P")
        nav.addAction(self.search_action)
        analysis = bar.addMenu("Analysis")
        self.explain_action=self._action("Explain function and evidence…",self._explain,"Ctrl+E")
        self.case_action=self._action("Case notebook…",lambda:self._explain(case=True))
        analysis.addActions([self.explain_action,self.case_action])
        analysis.addSeparator()
        self.triage_action = self._action("Static triage", self._triage, "Ctrl+Shift+I")
        self.json_action = self._action("Export triage JSON…", self._export_triage)
        self.intelligence_action=self._action("Behavior intelligence",self._intelligence,"Ctrl+Alt+B")
        analysis.addActions([self.intelligence_action,self.triage_action])
        file.insertAction(self.export_action, self.json_action)
        self.rules_action = self._action("Scan YARA rules…", self._choose_rules)
        self.compare_action = self._action("Compare samples…", self._compare)
        self.functions_action = self._action("Functions", self._functions, "Ctrl+Shift+F")
        self.diff_action = self._action("Function diff", self._diff, "Ctrl+Alt+D")
        analysis.addActions([self.rules_action, self.compare_action,self.functions_action,self.diff_action])

        view = self.view_menu = bar.addMenu("View")
        self.bytes_action=self._action("Auto-hide byte column in narrow listings",self._auto_bytes)
        self.bytes_action.setCheckable(True)
        self.bytes_action.setChecked(True)
        view.addAction(self.bytes_action)
        self.zoom_action=self._action("Maximize or restore pane",self.zoom_current,"F11")
        view.addAction(self.zoom_action)
        self.flow_action = self._action("Toggle flow graph", self._toggle_graph, "Ctrl+Space")
        view.addAction(self.flow_action)
        self.calls_action = self._action("Call graph", lambda:self._graph_tab(2), "Ctrl+Shift+G")
        self.flow_facts = self._action("Data flow", lambda:self.research.tabs.setCurrentWidget(self.research.flow.parentWidget()), "Ctrl+Shift+D")
        self.api_action = self._action("Windows API", lambda:self.research.show_api(self.current.target if self.current else None), "Ctrl+Alt+I")
        view.addActions([self.calls_action,self.flow_facts,self.api_action])
        self.decompile_action = self._action("C-like pseudocode", self._show_code, "F5")
        view.addAction(self.decompile_action)
        self.inspector_actions = []
        for index, name in enumerate(("Pseudocode", "Xrefs", "CFG", "Bytes", "Registers", "Lift", "Types")):
            self.inspector_actions.append(self._action(name, partial(self._inspector_tab, index)))
            view.addAction(self.inspector_actions[-1])
        tools = bar.addMenu("Tools")
        self.prev_action = self._action("Previous recorded event", lambda: self._replay_step(-1), "Alt+Up")
        self.next_action = self._action("Next recorded event", lambda: self._replay_step(1), "Alt+Down")
        tools.addActions([self.prev_action, self.next_action])
        extensions = bar.addMenu("Plugins")
        self.plugins_action = self._action("Query Studio…", self._plugins, "Ctrl+Alt+P")
        self.share_ai=self._action("External AI and MCP…",self._ai)
        extensions.addActions([self.plugins_action,self.share_ai])
        self.researcher_action=self._action("AI researcher session…",self._researcher)
        extensions.addAction(self.researcher_action)
        self.researcher_action.setEnabled(self.desktop is not None)
        help_menu = bar.addMenu("Help")
        self.keys_action=self._action("Keyboard shortcuts",self._keys,"F1")
        help_menu.addAction(self.keys_action)
        help_menu.addAction(self._action("About EREVOS", self._about))
        return bar

    def _toolbar(self):
        bar = QToolBar()
        bar.setIconSize(QSize(16, 16))
        bar.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon)
        def add(action,glyph,caption=""):
            action.setIcon(icon(glyph))
            if caption:action.setIconText(caption)
            action.setToolTip(action.text()+"    "+action.shortcut().toString())
            bar.addAction(action)
            if not caption:bar.widgetForAction(action).setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        add(self.open_action,"open","Open")
        bar.addSeparator()
        add(self.back,"back")
        add(self.forward,"forward")
        add(self.follow,"go")
        self.address_entry = QLineEdit()
        self.address_entry.setPlaceholderText("VA, rva:1000, or file:400")
        self.address_entry.setObjectName("Address")
        self.address_entry.setAccessibleName("Jump to address")
        self.address_entry.setToolTip("Ctrl+G   ·   Hex VA, rva:1000 or file:400")
        self.address_entry.setFixedWidth(174)
        self.address_entry.setClearButtonEnabled(True)
        self.address_entry.returnPressed.connect(self._go_text)
        bar.addWidget(self.address_entry)
        self.go_button = button("Go", self._go_text)
        bar.addWidget(self.go_button)
        add(self.find,"find")
        bar.addSeparator()
        add(self.functions_action,"functions","Functions")
        add(self.intelligence_action,"intel","Intelligence")
        add(self.diff_action,"diff","Compare")
        add(self.search_action,"commands","Commands")
        spacer = QWidget()
        spacer.setStyleSheet("background:transparent")
        spacer.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        bar.addWidget(spacer)
        self.build_status = text("Ready")
        self.build_status.setObjectName("BuildState")
        bar.addWidget(self.build_status)
        return bar

    def _column(self,title,widget):
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        header = PaneTitle(title)
        header.setObjectName("DockTitle")
        key={"Listing":"listing","Symbols":"symbols","Pseudocode":"code"}[title]
        bar,btn=pane_header(header,key,lambda:self.zoom(panel))
        self.zoom_buttons[panel]=btn
        layout.addWidget(bar)
        layout.addWidget(widget, 1)
        return panel, header

    def _panes(self):
        grid = QSplitter(Qt.Orientation.Horizontal)
        grid.setChildrenCollapsible(False)
        grid.addWidget(self._symbols_panel())
        right = self.right = QSplitter(Qt.Orientation.Vertical)
        right.setChildrenCollapsible(False)
        editors = self.editors = QSplitter(Qt.Orientation.Horizontal)
        editors.setChildrenCollapsible(False)
        editors.addWidget(self._listing_panel())
        editors.addWidget(self._inspect_panel())
        editors.setStretchFactor(0, 3)
        editors.setStretchFactor(1, 2)
        editors.setSizes([660, 480])
        right.addWidget(editors)

        self.research = ResearchPanel()
        self.research.browse_functions.clicked.connect(self.functions_action.trigger)
        self.research.browse_strings.clicked.connect(self._browse_strings)
        self.research.save_json.clicked.connect(self._export_triage)
        self.research.location_opened.connect(self._open_evidence)
        self.research.trace_imported.connect(self._import_trace)
        self.research.trace_moved.connect(self._replay_step)
        self.research.rules_selected.connect(self._choose_rules)
        self.research.comparison_selected.connect(self._compare)
        self.research.diff_button.clicked.connect(self._diff)
        self.research.expand.clicked.connect(lambda:self.zoom(self.research))
        self.zoom_buttons[self.research]=self.research.expand
        right.addWidget(self.research)
        right.setSizes([585, 330])
        grid.addWidget(right)
        grid.setStretchFactor(0, 0)
        grid.setStretchFactor(1, 1)
        grid.setSizes([235, 1190])
        return grid

    def _symbols_panel(self):
        area = QWidget()
        area.setMinimumWidth(174)
        layout = QVBoxLayout(area)
        layout.setContentsMargins(4, 4, 4, 4)
        layout.setSpacing(4)
        self.symbol_filter = QLineEdit()
        self.symbol_filter.setPlaceholderText("Search symbols, strings, notes")
        self.symbol_filter.setClearButtonEnabled(True)
        self.symbol_filter.textChanged.connect(self._fill_symbols)
        layout.addWidget(self.symbol_filter)
        self.symbols = QTreeWidget()
        self.symbols.setObjectName("Symbols")
        self.symbols.setHeaderHidden(True)
        self.symbols.setIndentation(14)
        self.symbols.setUniformRowHeights(True)
        self.symbols.setAlternatingRowColors(True)
        self.symbols.itemClicked.connect(self._select_symbol)
        self.symbols.itemActivated.connect(self._select_symbol)
        layout.addWidget(self.symbols)
        panel, _ = self._column("Symbols", area)
        return panel

    def _listing_panel(self):
        self.model = ListingModel(self)
        self.listing = ListingView()
        self.listing.setAccessibleName("Instruction listing")
        self.listing.setModel(self.model)
        self.listing.setAlternatingRowColors(True)
        self.listing.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.listing.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.listing.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.listing.setShowGrid(False)
        self.listing.horizontalHeader().setDefaultAlignment(Qt.AlignmentFlag.AlignLeft|Qt.AlignmentFlag.AlignVCenter)
        self.listing.verticalHeader().hide()
        self.listing.verticalHeader().setDefaultSectionSize(22)
        self.listing.horizontalHeader().setStretchLastSection(True)
        for index, width in enumerate((145, 128, 232, 115)):
            self.listing.setColumnWidth(index, width)
        self.listing.selectionModel().currentChanged.connect(self._select_row)
        self.listing.doubleClicked.connect(self._follow)
        self.code_tabs = QTabWidget()
        self.graph = FlowView()
        self.graph.selected.connect(self._select_graph)
        self.code_tabs.addTab(self.listing, "Listing")
        self.code_tabs.addTab(self.graph, "Flow graph")
        self.calls = CallView()
        self.calls.selected.connect(self._call_selected)
        self.code_tabs.addTab(self.calls,"Call graph")
        self.code_tabs.currentChanged.connect(self._draw_graph)
        panel, self.listing_title = self._column("Listing", self.code_tabs)
        self.find_strip=FindStrip(self)
        panel.layout().insertWidget(1,self.find_strip)
        return panel

    def _search_all(self):
        self.tools.palette()

    def _toggle_graph(self):
        self._graph_tab(1 if self.code_tabs.currentIndex() == 0 else 0)

    def _graph_tab(self,index):
        if self.maximized_pane is not self.code_tabs.parentWidget():self.restore_panes()
        self.code_tabs.setCurrentIndex(index)

    def _call_selected(self, va):
        target, site = self.calls.targets.get(va,(va,va))
        if va == self.focus or va == site and (target is None or target in self.image.imports or not self.decoder.is_code(target)):
            self.code_tabs.setCurrentIndex(0)
            self.go(va)
            if target in self.image.imports:
                self.research.show_api(target)
        else:
            self.go(va)

    def _draw_graph(self, *_):
        if self.code_tabs.currentIndex() == 2 and self.decoder:
            self.calls.draw_calls(self.decoder,self.focus,self.model.rows)
        if self.code_tabs.currentIndex() == 1 and self.decoder:
            va = self.current.va if self.current else self.focus or 0
            self.graph.draw_blocks(self.model.rows, self.blocks, va)

    def _select_graph(self, va):
        if va in self.rows_by_address:
            self._focus_row(self.rows_by_address[va])
            self._remember(("va", va))
            self.inspect.setCurrentWidget(self.pseudo)
        else:
            self.go(va)

    @staticmethod
    def _editor(placeholder=""):
        edit = CodeEditor()
        edit.setFont(QFont(MONO, 10))
        edit.fit()
        edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        edit.setReadOnly(True)
        edit.setPlaceholderText(placeholder)
        return edit

    def _inspect_panel(self):
        self.inspect = QTabWidget()
        self.inspect.setMinimumWidth(240)
        self.pseudo = self._editor("Select a function to reconstruct C-like pseudocode.")
        self.colors = CodeStyle(self.pseudo.document())
        self.lift = self._editor("Instruction-by-instruction translation")
        self.pseudo.cursorPositionChanged.connect(self._pseudo_selected)
        self.xrefs = EvidenceTable(["Reference", "Address", "Symbol"], (115, 115))
        self.cfg = EvidenceTable(["Block start", "Last byte", "Successors"], (115, 115))
        self.bytes = self._editor("Select a location to view bytes.")
        self.registers = EvidenceTable(["Register", "Recorded value"], (110,))
        self.type_info = EvidenceTable(["Value", "Inferred type", "Evidence"], (84, 148))
        for table in (self.xrefs, self.cfg, self.type_info):
            table.location_opened.connect(self._open_evidence)
        for caption, pane in (("Pseudocode", self.pseudo), ("Xrefs", self.xrefs), ("CFG", self.cfg),
                              ("Bytes", self.bytes), ("Registers", self.registers), ("Lift", self.lift), ("Types", self.type_info)):
            self.inspect.addTab(pane, caption)
        panel, self.inspect_title = self._column("Pseudocode", self.inspect)
        self.brief = text()
        self.brief.setWordWrap(True)
        self.brief.setStyleSheet("background:#132430;color:#98c7cd;padding:4px 8px;")
        panel.layout().insertWidget(1, self.brief)
        self.inspect.currentChanged.connect(self._update_inspect_title)
        return panel

    def _show_code(self):
        if self.maximized_pane and not self.maximized_pane.isAncestorOf(self.inspect):self.restore_panes()
        self.inspect.setCurrentWidget(self.pseudo)
        self.pseudo.setFocus()

    def _inspector_tab(self, index, _checked=False):
        if self.maximized_pane is not self.inspect.parentWidget():self.restore_panes()
        self.inspect.setCurrentIndex(index)

    def _update_inspect_title(self, index):
        suffix = f" · {self.current.va:X}" if self.current else ""
        if index == 0 and self.decoder and self.decoder.is_arm:
            mode=self.decoder.mode_at(self.focus) if self.focus is not None else self.image.arch
            self.inspect_title.setText(f"{mode} · Pseudocode{suffix}")
            self.inspect_title.setToolTip("Structured local branches with register-level fallback. Check Lift for each instruction.")
            return
        self.inspect_title.setText(f"{self.inspect.tabText(index)}{suffix}" + ("   ·   C-like  /  inferred" if index == 0 else ""))
        if index == 0:
            self.inspect_title.setToolTip("C-like reconstruction. Types, arguments and returns are inferred. Check Listing or Lift for exact instructions.")
        else:
            self.inspect_title.setToolTip("")


    def _managed(self):
        if self.image:
            self.lang_view=SourceView(self)
            self.lang_view.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose,False)
            self.lang_view.open()

    def _researcher(self):
        from .researcher import Researcher
        if not getattr(self.desktop,"researcher",None):
            self.desktop.researcher=Researcher(self.desktop)
        dialog=self.desktop.researcher
        dialog.show()
        dialog.raise_()

    def _ai(self):
        if self.image:
            self.summary_dialog = Summary(self)
            self.summary_dialog.open()

    def _plugins(self):
        if self.image is None:return
        from .plugin_ui import Studio
        dialog=getattr(self,"plugin_dialog",None)
        if dialog is None or dialog.image is not self.image:
            self.plugin_dialog=dialog=Studio(self)
        dialog.show()
        dialog.raise_()
        dialog.activateWindow()

    def open_image(self):
        if self.desktop:
            return self.desktop.open_files()
        path, _ = QFileDialog.getOpenFileName(self, "Open file", self.open_directory, OPEN_FILTER)
        if path:
            self.open_directory = str(Path(path).parent)
            self.load(path)

    def load(self, path, member=None, digest=None):
        self.member=member or (self.pending or {}).get("member")
        digest=digest or (self.pending or {}).get("container_sha")
        self.file_path = str(Path(path).absolute())
        if getattr(self,"plugin_dialog",None):
            self.plugin_dialog.reject()
            self.plugin_dialog=None
        if getattr(self,"summary_dialog",None):
            self.summary_dialog.reject()
        self.ai_button.setEnabled(False)
        self.share_ai.setEnabled(False)
        self.plugins_action.setEnabled(False)
        self.restore_panes()
        self.load_generation += 1
        generation = self.load_generation
        self.build_status.setText("Analyzing…")
        self.welcome.open_file.setText("  Analyzing…")
        self.welcome.open_file.setEnabled(False)
        self.arch_status.setText("READING")
        self.statusBar().showMessage("Reading sample…")
        self.statusBar().showMessage(f"Reading {Path(path).name}")
        self.jobs.load_latest(partial(_analyze, path,self.member,digest), partial(self._loaded, generation))

    def _loaded(self, generation, result, error):
        if generation != self.load_generation:
            return
        self.welcome.open_file.setText("  Open file     Ctrl+O")
        self.welcome.open_file.setEnabled(True)
        if not error and self.pending and result[0].sha256 != self.pending["sha256"]:
            error = "SHA-256 mismatch. Choose the original file to recover this tab."
        if error:
            if self.desktop:
                self.desktop.failed(self, error)
            self.build_status.setText("Load failed")
            self.arch_status.setText("LOAD FAILED")
            self._message(error)
            return
        if self.package_view:
            self.package_view.hide()
            self.package_view.deleteLater()
            self.package_view = None
        android = isinstance(result[0], apk.Package)
        dotnet = not android and bool(result[0].directory(14)[0])
        self.source_button.setVisible(dotnet or (android and any(r[0]=="DEX" for r in result[0].rows)))
        self.source_button.setText("Decompile Java" if android else "Decompile C#")
        self.ai_button.show()
        self.export.show()
        self.main_toolbar.setVisible(not android)
        self.zoom_action.setEnabled(not android)
        for menu in self.edit_menu.parentWidget().actions():
            if menu.menu() and menu.text() not in ("File","Plugins","Help"):
                menu.setVisible(not android)
        if android:
            for key in list(self.tools.floats):
                self.tools.dock(key)
            self.image = self.decoder = self.annotations = self.current = self.focus = None
            self.history.clear()
            self.history_position = -1
            self._refresh_actions()
            self.image = result[0]
            self.plugins_action.setEnabled(True)
            self.panes.hide()
            self.welcome.hide()
            self.package_view = PackageView(self)
            self.centralWidget().layout().addWidget(self.package_view,1)
            self.sample_name.setText("DEX" if self.file_path.lower().endswith(".dex") else "APK")
            self.arch_status.setText("Dalvik DEX" if self.file_path.lower().endswith(".dex") else "Android APK")
            self.address_status.clear()
            self.ai_button.setEnabled(True)
            self.share_ai.setEnabled(True)
            for action in (self.export_action,self.json_action,self.export,self.intelligence_action):
                action.setEnabled(True)
            self.search_action.setEnabled(False)
            self._message("Android data indexed locally.")
            if self.desktop:
                self.desktop.loaded(self)
            return
        self.image, self.decoder, techniques, rules, yara_error, entropy, self.inventory = result
        arm = self.decoder.is_arm
        self.inspect.setTabText(0, "Pseudocode")
        self.inspector_actions[0].setText(self.inspect.tabText(0))
        self.inspect.setTabEnabled(6, True)
        self.inspector_actions[6].setEnabled(True)
        self.decompile_action.setText("ARM pseudocode" if arm else "C-like pseudocode")
        self.copy_code.setText("Copy ARM pseudocode" if arm else "Copy C-like function")
        self.original_names = self.decoder.names.copy()
        self.research.inventory = self.inventory
        self.auto_diff = False
        self.setWindowTitle(f"EREVOS · {self.image.name}")
        self.sample_name.setText(f"{self.image.format}   /   {self.image.arch}")
        self.sample_name.setToolTip(self.file_path)
        self.arch_status.setText(f"{self.image.format} {self.image.arch}   Base {self.image.image_base:X}")
        if dotnet:
            self.arch_status.setText(".NET  ·  PE host stub  /  Choose Decompile C# for IL")
        self.annotations = AnnotationStore(self.image.sha256)
        annotation_error = ""
        try:
            if self.pending:
                self.annotations.isolated = True
                self.annotations.restore(self.pending["notes"])
            else:
                self.annotations.load()
        except (OSError, ValueError) as exc:
            annotation_error = str(exc)
        self.annotations.changed = self.tools.edited
        self.model.notes, self.model.decoder = self.annotations, self.decoder
        for va, name in self.annotations.names.items():
            if va in self.decoder.names:
                self.decoder.names[va] = name
        for address, raw in self.annotations.prototypes.items():
            if address in self.decoder.names:
                try:
                    self.image.prototype_edits[address] = signatures.parse(raw,"function")
                except ValueError:
                    annotation_error = "Invalid saved prototype ignored"
        self.trace_position = -1
        self.welcome.hide()
        self.panes.show()
        self.code_tabs.setCurrentIndex(0)
        self.symbol_filter.clear()
        self.research.set_sample(self.image, techniques, rules, yara_error, self.decoder, entropy)
        self.research.tabs.setCurrentIndex(0)
        self.registers.clear()
        self.focus = None
        self.history.clear()
        self.history_position = -1
        self._replace_rows((), None)
        self.bytes.clear()
        self.address_entry.clear()
        self.address_status.clear()
        self._fill_symbols()
        entry = self.image.entry
        start = entry if entry and self.decoder.is_code(entry) else next(iter(self.decoder.starts), None)
        if start is not None:
            self.go(start)
        self.build_status.setText("Partial index" if self.inventory.limited else "Indexed")
        self.build_status.setToolTip(self.research.stats)
        details = f"{len(self.decoder.starts):,} functions   ·   {len(self.image.imports):,} import slots   ·   {len(self.image.strings()):,} strings"
        if self.decoder.index_limited:
            details += " · Reference index bounded"
        self.ready_text=details
        self.statusBar().showMessage(details if not annotation_error else f"{details} · Annotations: {annotation_error}")
        self._refresh_actions()
        if self.isVisible():self.listing.setFocus()

        if self.desktop:
            self.desktop.loaded(self)

    def _fill_symbols(self):
        self.symbols.clear()
        self.function_nodes={}
        if not self.decoder:
            return
        query = self.symbol_filter.text().strip().casefold()
        groups = (
            ("Bookmarks", ((msg, va) for va, msg in self.annotations.bookmarks.items())),
            ("Sections", ((row.name, self.image.image_base + row.rva) for row in self.image.sections)),
            ("Imports", ((row.label, row.va) for row in self.image.imports.values())),
            ("Exports", ((name, va) for va, name in self.image.exports.items())),
            ("Strings", ((row.text, row.va) for row in self.image.strings())),
            ("Notes", ((msg, va) for va, msg in self.annotations.comments.items())),
            ("Functions", ((name, va) for va, name in sorted(self.decoder.names.items()))),
        )
        for name, entries in groups:
            hits = [(label, va) for label, va in entries if query in label.casefold() or query in f"{va:x}"]
            if not hits and query:
                continue
            root = QTreeWidgetItem(self.symbols, [f"{name} ({len(hits):,})"])
            root.setForeground(0,QColor("#86cfc6"))
            for label, va in hits[:1400]:
                item = QTreeWidgetItem(root, [label[:115]])
                item.setData(0, ROLE, va)
                if name=="Functions":self.function_nodes[va]=item
                if va in self.annotations.colors:
                    item.setForeground(0, QColor(COLORS[self.annotations.colors[va]]))
                item.setToolTip(0, f"{label}\nVA 0x{va:X}")
            if len(hits) > 1400:
                QTreeWidgetItem(root, ["Filter to see more entries"])
            root.setExpanded(bool(query) or name in ("Bookmarks","Functions") and bool(hits))

    def _browse_strings(self):
        self.restore_panes()
        self.symbol_filter.clear()
        for i in range(self.symbols.topLevelItemCount()):
            group=self.symbols.topLevelItem(i)
            if group.text(0).startswith("Strings ("):
                group.setExpanded(True)
                self.symbols.setCurrentItem(group.child(0) or group)
                self.symbols.setFocus()
                break

    def _select_symbol(self, item, _column):
        value = item.data(0, ROLE)
        if isinstance(value, int):
            self.restore_panes()
            self.go(value)

    def _go_focus(self):
        self.address_entry.setFocus()
        self.address_entry.selectAll()

    def _go_text(self):
        if not self.image:
            return
        match = ADDRESS.fullmatch(self.address_entry.text().strip())
        if not match:
            self._message("Enter hexadecimal VA, rva:1000, or file:400.")
            return
        mode, value = (match[1] or "va").casefold(), int(match[2], 16)
        if mode == "file":
            self._show_file(value)
        else:
            self.go(self.image.image_base + value if mode == "rva" else value)

    def go(self, va, *, remember=True, show_pseudo=True):
        if self.image and self.image.arch in ("ARMv7","ARM32") and self.decoder.mode_at(va & ~1)=="ARMv7" and self.decoder.is_code(va & ~1):
            va &= ~1
        if self.image is None or self.image.offset(va) is None:
            self._message(f"VA 0x{va:X} has no file-backed bytes.")
            return False
        if self.statusBar().currentMessage().startswith(("Enter hexadecimal","VA 0x")):
            self.statusBar().showMessage(getattr(self,"ready_text",""))
        if not self.decoder.is_code(va):
            self._show_file(self.image.offset(va), remember=False)
            self.address_entry.setText(f"0x{va:X}")
        else:
            if va not in self.rows_by_address or va in self.decoder.names and va != self.focus:
                start = self.decoder.containing(va)
                rows = self.decoder.listing(start)
                if not any(row.va == va for row in rows):
                    start, rows = va, self.decoder.listing(va, limit=512)
                self._replace_rows(rows, start)
            if va in self.rows_by_address:
                self._focus_row(self.rows_by_address[va])
                if show_pseudo:
                    self.inspect.setCurrentWidget(self.pseudo)
            else:
                self._show_file(self.image.offset(va), remember=False)
        if remember:
            self._remember(("va", va))
        return True

    def _replace_rows(self, rows, start):
        self.focus = start
        if start is not None and start in self.function_nodes and not self.symbol_filter.text() and not self.symbols.hasFocus():
            self.symbols.setCurrentItem(self.function_nodes[start])
        self.current = None
        self.rows_by_address = {row.va: index for index, row in enumerate(rows)}
        self.find_strip.hide()
        self.find_strip.hits=[]
        self.model.replace(rows)
        name = self.decoder.names.get(start) if self.decoder else None
        suffix = (name or f"0x{start:X}") if start is not None else ""
        self.listing_title.setText(f"Listing · {suffix}" if suffix else "Listing")
        self.listing_title.setStyleSheet("color:"+COLORS.get(self.annotations.colors.get(start),"#f0f0e2"))
        self.listing_title.setToolTip(
            f"{len(rows):,} decoded instructions. File-backed linear listing with a bounded range."
            if rows else ""
        )
        mode=self.decoder.mode_at(start) if start is not None else self.image.arch
        self.source = decompile(rows, mode, name or f"sub_{start or 0:X}", self.image)
        self.raw_source = self.source
        self.source = layouts.apply(self.raw_source,self.annotations.structures.get(start,{}))
        self.source = apply_aliases(self.source, self.annotations.locals.get(start,{}))
        self.research.source = self.source
        self.model.unreached = self.source.unreached
        self.research.set_flow(rows,self.source)
        self.type_info.clear()
        for index, value, kind, reason in self.source.evidence:
            self.type_info.row(value, kind, reason, location=("va", rows[index].va))
        if not self.source.evidence:
            self.type_info.row("", "", "No inferred argument or switch evidence")
        blocker = QSignalBlocker(self.pseudo)
        self.pseudo.setPlainText(self.source.text)
        self.lift.setPlainText("\n".join(f"{r.va:X}   {r.pseudo}" for r in rows))
        del blocker
        self.xrefs.clear()
        self.cfg.clear()
        self.blocks = self.decoder.blocks(rows) if self.decoder else ()
        explanation=describe(self.image,rows,self.blocks) if rows else "No decoded instructions"
        self.brief.setText(explanation.splitlines()[0])
        self.brief.setToolTip(explanation)
        self._draw_graph()
        for block in self.blocks:
            children = ", ".join(f"{target:X}" for target in block.successors) or "—"
            row = self.cfg.row(f"{block.start:X}", f"{block.end - 1:X}", children, location=("va", block.start))
            row.setToolTip(2, children)
        self.research.update_behavior(rows)
        self.research.set_trace_position(self.trace_position)
        self._update_inspect_title(self.inspect.currentIndex())

    def _focus_row(self, index):
        model_index = self.model.index(index, 0)
        changed = self.listing.currentIndex() != model_index
        self.listing.setCurrentIndex(model_index)
        self.listing.scrollTo(model_index)
        if not changed:
            self._select_row(model_index)

    def _select_row(self, index, _previous=None):
        if not index.isValid():
            return
        row = self.model.rows[index.row()]
        self.current = row
        if self.code_tabs.currentIndex() == 1:
            if row.va not in self.graph.nodes:
                self._draw_graph()
            self.graph.highlight(row.va, True)
        self.address_entry.setText(f"0x{row.va:X}")
        self.address_status.setText(f"VA {row.va:X}  ·  File {row.offset:X}")
        self._update_inspect_title(self.inspect.currentIndex())
        self._render_bytes(row.offset)
        mark=QTextEdit.ExtraSelection()
        mark.cursor=self.bytes.textCursor()
        mark.cursor.setPosition(10)
        mark.cursor.setPosition(10+len(row.raw)*3-1,QTextCursor.MoveMode.KeepAnchor)
        mark.format.setBackground(QColor("#226657"))
        self.bytes.setExtraSelections([mark])
        self._highlight_pseudo(index.row())
        self._fill_xrefs(row)
        comment = self.annotations.comments.get(row.va) if self.annotations else None
        if comment:
            self.statusBar().showMessage(f"Comment: {comment}", 5500)
        self._refresh_actions()

    def _highlight_pseudo(self, index):
        line = self.source.row_to_line[index]
        block = self.pseudo.document().findBlockByNumber(line)
        self.lift.setTextCursor(QTextCursor(self.lift.document().findBlockByNumber(index)))
        if not block.isValid():
            return
        blocker = QSignalBlocker(self.pseudo)
        cursor = QTextCursor(block)
        mark = QTextEdit.ExtraSelection()
        mark.cursor = cursor
        mark.format.setBackground(QColor("#24545b"))
        mark.format.setProperty(QTextFormat.Property.FullWidthSelection, True)
        self.pseudo.setExtraSelections([mark])
        if not self.pseudo.hasFocus() or self.source.line_to_row[self.pseudo.textCursor().blockNumber()] != index:
            self.pseudo.setTextCursor(cursor)
            self.pseudo.ensureCursorVisible()
        del blocker

    def _pseudo_selected(self):
        if self.pseudo.hasFocus():
            line = self.pseudo.textCursor().blockNumber()
            if 0 <= line < len(self.source.line_to_row):
                self._focus_row(self.source.line_to_row[line])

    def _fill_xrefs(self, row):
        self.xrefs.clear()
        for address, flow in sorted(self.decoder.inbound.get(row.va, ()))[:400]:
            self.xrefs.row(f"Inbound {flow}", f"{address:X}", self.decoder.names.get(address, ""),
                           location=("va", address))
        if row.target is not None:
            self.xrefs.row(f"Outbound {row.flow}", f"{row.target:X}", row.reference, location=("va", row.target))
        if row.data_reference is not None:
            self.xrefs.row("String reference", f"{row.data_reference:X}", row.reference,
                           location=("va", row.data_reference))
        if not self.xrefs.topLevelItemCount():
            hint = "No references in the current index"
            if self.decoder.index_limited:
                hint += " (bounded)"
            self.xrefs.row("", "", hint)

    def _follow(self, _index=None):
        if self.current:
            target = self.current.target if self.current.target is not None else self.current.data_reference
            if target is not None:
                self.go(target)

    def _show_file(self, offset, *, remember=True):
        if not self.image or not 0 <= offset < len(self.image.data):
            self._message(f"File offset 0x{offset:X} is outside the sample.")
            return
        self.current = None
        self.xrefs.clear()
        self.pseudo.setExtraSelections([])
        self.listing.clearSelection()
        self.address_entry.setText(f"file:{offset:X}")
        self.address_status.setText(f"File {offset:X}")
        mapped = self.image.va_at_offset(offset)
        for address, flow in sorted(self.decoder.inbound.get(mapped, ()))[:400]:
            self.xrefs.row(f"Inbound {flow}", f"{address:X}", self.decoder.names.get(self.decoder.containing(address), ""),
                           location=("va", address))
        self._render_bytes(offset)
        self.inspect.setCurrentWidget(self.bytes)
        self._update_inspect_title(self.inspect.currentIndex())
        if remember:
            self._remember(("file", offset))
        self._refresh_actions()

    def _render_bytes(self, offset):
        self.bytes.setExtraSelections([])
        data = self.image.data[offset:offset + 256]
        lines = []
        for start in range(0, len(data), 16):
            chunk = data[start:start + 16]
            chars = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
            lines.append(f"{offset + start:08X}  {chunk.hex(' ').upper():<47}  {chars}")
        self.bytes.setPlainText("\n".join(lines))

    def _remember(self, location):
        if self.history_position >= 0 and self.history[self.history_position] == location:
            return
        self.history = (self.history[:self.history_position + 1] + [location])[-256:]
        self.history_position = len(self.history) - 1
        self._refresh_actions()

    def _history_step(self, delta):
        index = self.history_position + delta
        if 0 <= index < len(self.history):
            self.history_position = index
            mode, value = self.history[index]
            if mode == "va":
                self.go(value, remember=False)
            else:
                self._show_file(value, remember=False)
            self._refresh_actions()

    def _open_evidence(self, location):
        if self.maximized_pane is self.research:self.restore_panes()
        mode, value = location
        if mode == "va":
            self.go(value)
        elif mode == "file":
            self._show_file(value)
        elif mode == "event":
            self._replay(value)
        elif mode == "technique":
            self.research.tabs.setCurrentIndex(3)
            self.research.attack.setCurrentItem(self.research.attack.topLevelItem(value))


    def _keys(self):
        self.keys_dialog=shortcuts(self)

    def _find(self):
        if self.maximized_pane is not self.code_tabs.parentWidget():self.restore_panes()
        self.code_tabs.setCurrentIndex(0)
        self.find_strip.show()
        self.find_strip.field.setFocus()
        self.find_strip.field.selectAll()
        self.find_strip.search()

    def _match(self,delta):
        if self.find_strip.isHidden() or self.code_tabs.currentIndex()!=0:self._find()
        else:self.find_strip.step(delta)

    def _functions(self):
        if self.image:
            self.function_dialog = FunctionBrowser(self)
            self.function_dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
            self.function_dialog.open()

    def set_alias(self, va, key, value):
        ann = self.annotations
        before_names = ann.names.copy()
        before_locals = ann.locals.copy()
        if key:
            local = ann.locals.get(va,{}).copy()
            if value:
                local[key] = value
            else:
                local.pop(key,None)
            if local:
                ann.locals[va] = local
            else:
                ann.locals.pop(va,None)
        elif value:
            ann.names[va] = value
        else:
            ann.names.pop(va,None)
        try:
            ann.save()
        except OSError as exc:
            ann.names,ann.locals = before_names,before_locals
            return str(exc)
        self.decoder.names[va] = ann.names.get(va,self.original_names[va])
        current = self.current.va if self.current else self.focus
        self._fill_symbols()
        if current is not None:
            self.focus = None
            self.rows_by_address.clear()
            self.go(current,remember=False)
        return ""

    def _prototype(self):
        if self.focus not in self.decoder.names:
            return
        va = self.focus
        name = identifier(self.decoder.names[va])
        current = decompile(self.model.rows,self.image.arch,name,self.image)
        header = next((line for line in current.text.splitlines() if f" {name}(" in line),"")
        if not header:
            return
        prompt = "Change return and parameter types. Keep arg1, arg2, … in order. Clear to restore inference."
        value = header
        while True:
            value,ok = QInputDialog.getText(self,"Function prototype",prompt,text=value)
            if not ok:
                return
            value = value.strip()
            try:
                edited = signatures.parse(value,name) if value else None
                if edited:
                    if self.decoder.is_arm:
                        from .arm_source import render
                        from types import SimpleNamespace
                        trial=render(self.model.rows,self.image.arch,name,SimpleNamespace(prototype_edits={va:edited}))
                        for _,_,kind,note in trial.evidence:
                            if kind=="Inactive prototype":raise ValueError(note)
                    used = {int(n) for n in re.findall(r"\barg(\d+)\b",current.text.split(header,1)[-1])}
                    if used and max(used)>len(edited.args):
                        raise ValueError("Keep parameters referenced by this function.")
                break
            except ValueError as exc:
                prompt = str(exc)
        saved = self.annotations.prototypes.copy()
        if edited:
            self.annotations.prototypes[va] = edited.text.replace(name+"(", "function(",1)
        else:
            self.annotations.prototypes.pop(va,None)
        try:
            self.annotations.save()
        except OSError as exc:
            self.annotations.prototypes = saved
            self._message(f"Prototype save failed · {exc}")
            return
        if edited:
            self.image.prototype_edits[va] = edited
        else:
            self.image.prototype_edits.pop(va,None)
        addr = self.current.va if self.current else va
        self.rows_by_address.clear()
        self.go(addr,remember=False)
        self._message("Prototype saved" if edited else "Inferred prototype restored")

    def _rename(self):
        if self.focus not in (self.decoder.names if self.decoder else {}):
            return
        va = self.focus
        value, ok = QInputDialog.getText(self, "Rename function", "Name", text=self.decoder.names[va])
        value = value.strip()
        if ok and value and len(value) <= 120:
            self.annotations.names[va] = value
            self.decoder.names[va] = value
            self._save_annotations()
            active = self.current.va if self.current else va
            self._fill_symbols()
            self.focus = None
            self.rows_by_address.clear()
            self.go(active, remember=False)

    def _comment(self):
        row = self.current
        if not row:
            return
        old = self.annotations.comments.get(row.va, "")
        value, ok = QInputDialog.getText(self, "Comment instruction", f"VA 0x{row.va:X}", text=old)
        if not ok:
            return
        if value.strip():
            self.annotations.comments[row.va] = value.strip()[:4000]
        else:
            self.annotations.comments.pop(row.va, None)
        self._save_annotations()
        self._fill_symbols()

    def _save_annotations(self):
        try:
            self.annotations.save()
            self._message("Annotation saved.")
        except OSError as exc:
            self.tools.reload_notes()
            self._message(f"Could not save annotations: {exc}")

    def _copy_code(self):
        if self.model.rows:
            QApplication.clipboard().setText(self.source.text)
            self._message("ARM pseudocode copied." if self.decoder.is_arm else "C-like function copied.")

    def _copy_address(self):
        if self.current:
            QApplication.clipboard().setText(f"0x{self.current.va:X}")
            self._message("Address copied.")

    def _import_trace(self):
        if not self.image:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Import recorded trace", self.open_directory, "EREVOS trace (*.json)")
        if path:
            image = self.image
            self.jobs.start(partial(Trace.open, path, image.sha256), partial(self._trace_loaded, image))

    def _trace_loaded(self, image, trace, error):
        if image is not self.image:
            return
        if error:
            self._message(error)
            return
        if self.desktop:
            self.desktop.dirty()
        self.research.trace = trace
        self.research.tabs.setCurrentIndex(1)
        self.research.update_behavior(self.model.rows)
        self._replay(0)

    def _replay_step(self, delta):
        self._replay(self.trace_position + delta)

    def _replay(self, index):
        trace = self.research.trace
        if not trace or not 0 <= index < len(trace.events):
            return
        self.trace_position = index
        event = trace.events[index]
        if event.rva is not None:
            self.go(self.image.image_base + event.rva, remember=False, show_pseudo=False)
        self.registers.clear()
        for name, value in event.registers:
            self.registers.row(name.upper(), value)
        if not event.registers:
            self.registers.row("", "No registers in this event")
        self.inspect.setCurrentWidget(self.registers)
        self.research.set_trace_position(index)
        self._message(f"Recorded event · {event.time_ms:,} ms · {event.event}")
        self._refresh_actions()

    def _choose_rules(self):
        if not self.image:
            return
        paths, _ = QFileDialog.getOpenFileNames(self, "Select local YARA rules", self.open_directory, "YARA rules (*.yar *.yara)")
        if paths:
            image = self.image
            self.research.tabs.setCurrentIndex(2)
            self.research.run_rules.setEnabled(False)
            self.research.yara_status.setText("Scanning local rule files…")
            self.jobs.start(partial(scan, image, paths), partial(self._rules_loaded, image))

    def _rules_loaded(self, image, rules, error):
        if image is self.image:
            self.research.run_rules.setEnabled(True)
            self.custom_rules = bool(rules)
            if self.desktop and rules:
                self.desktop.dirty()
            self.research.set_rule_result(rules, error)
            self.research.update_behavior(self.model.rows)

    def _diff(self):
        if self.research.candidate_index is None:
            self._compare(open_diff=True)
            return
        self.diff_dialog = DiffBrowser(self)
        self.diff_dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.diff_dialog.open()

    def _compare(self, checked=False, open_diff=False):
        if not self.image:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Select a native candidate", self.open_directory, OPEN_FILTER)
        if path:
            self.research.tabs.setCurrentIndex(5)
            self.start_compare(path, open_diff)

    def start_compare(self, path, open_diff=False, expected=None):
        self.compare_path = str(Path(path).absolute())
        self.expected_candidate = expected
        image = self.image
        self.research.compare_button.setEnabled(False)
        self.research.set_comparison(None)
        self.research.compare_status.setText("Indexing candidate functions…")
        self.compare_action.setEnabled(False)
        self.diff_action.setEnabled(False)
        self.auto_diff = open_diff
        self.jobs.start(partial(_compare_functions,image,self.inventory,path),
                        partial(self._comparison_loaded, image, Path(path).name))

    def _comparison_loaded(self, image, name, result, error):
        if image is self.image:
            self.research.compare_button.setEnabled(True)
            self.compare_action.setEnabled(True)
            self.diff_action.setEnabled(True)
            if result and self.expected_candidate and result[-1].sha256 != self.expected_candidate:
                result, error = None, "Candidate SHA-256 mismatch"
            self.research.set_comparison(result, name, error)
            if result and self.desktop and not self.expected_candidate:
                self.desktop.dirty()
            if result and self.auto_diff:
                self._diff()
            self.auto_diff = False

    def _explain(self, checked=False, case=False):
        from .desk import Desk
        if self.decoder and self.model.rows and self.focus is not None:
            dialog=Desk(self)
            if case:
                dialog.tabs.setCurrentIndex(2)
            dialog.exec()
            dialog.deleteLater()

    def _intelligence(self):
        if self.package_view:
            self.package_view.select("Intelligence")
            return
        if self.maximized_pane is not self.research:self.restore_panes()
        self.research.tabs.setCurrentIndex(0)
        self.research.query.clear()
        self.research.mode.setCurrentText("Intelligence")
        self.research.query.setFocus()

    def _triage(self):
        self.restore_panes()
        self.research.tabs.setCurrentIndex(0)
        self.research.mode.setCurrentIndex(0)
        self.research.query.setFocus()

    def _export_triage(self):
        if self.package_view:
            return self.package_view.save("json")
        if not self.image:
            return
        suggestion = str(Path(self.open_directory) / f"{Path(self.image.name).stem}-triage.json")
        path, _ = QFileDialog.getSaveFileName(self, "Export all static findings", suggestion, "JSON (*.json)")
        if not path:
            return
        try:
            if Path(path).suffix.lower() != ".json" or Path(path).resolve() == Path(self.file_path).resolve():
                raise ValueError("Select a separate .json file.")
            triage.export(path, self.research)
            self._message("Static triage JSON saved.")
        except (ValueError, OSError) as exc:
            QMessageBox.warning(self, "Export failed", str(exc))

    def _export(self):
        if self.package_view:
            return self.package_view.save("html")
        if not self.image:
            return
        suggestion = str(Path(self.open_directory) / f"{Path(self.image.name).stem}-erevos.html")
        path, _ = QFileDialog.getSaveFileName(self, "Export analysis report", suggestion, "HTML files (*.html)")
        if not path:
            return
        try:
            if Path(path).resolve()==Path(self.file_path).resolve() or Path(path).suffix.lower() not in ('.html','.htm'):
                raise OSError('Choose a separate HTML file.')
            export_report(path, self.image, self.model.rows, self.research, self.annotations)
            self._message("HTML report saved.")
        except OSError as exc:
            self._message(f"Report export failed: {exc}")

    def _refresh_actions(self):
        image = self.image is not None
        self.zoom_action.setEnabled(self.decoder is not None)
        for action in (self.explain_action,self.case_action):
            action.setEnabled(bool(self.decoder and self.focus is not None and self.model.rows))
        self.plugins_action.setEnabled(image)
        self.ai_button.setEnabled(image)
        self.share_ai.setEnabled(image)
        for item in (self.intelligence_action,self.triage_action, self.json_action, self.export, self.export_action, self.import_action, self.search_action, self.flow_action, self.decompile_action, self.calls_action, self.flow_facts, self.api_action, self.rules_action, self.functions_action,
                     self.address_entry, self.go_button, self.goto_action):
            item.setEnabled(image)
        self.compare_action.setEnabled(image and self.research.compare_button.isEnabled())
        self.diff_action.setEnabled(image and self.research.compare_button.isEnabled())
        self.back.setEnabled(self.history_position > 0)
        self.forward.setEnabled(0 <= self.history_position < len(self.history) - 1)
        self.copy_action.setEnabled(self.current is not None)
        self.comment_action.setEnabled(self.current is not None)
        self.rename_action.setEnabled(bool(self.decoder and self.focus in self.decoder.names))
        self.library_action.setEnabled(self.decoder is not None and self.annotations is not None)
        self.layout_action.setEnabled(bool(self.focus is not None and hasattr(self,"raw_source") and bool(self.raw_source.text)))
        self.prototype_action.setEnabled(self.rename_action.isEnabled() and bool(self.model.rows))
        for action in (self.find,self.next_hit,self.prev_hit):action.setEnabled(bool(self.model.rows) and image)
        self.copy_code.setEnabled(bool(self.model.rows))
        self.follow.setEnabled(bool(self.current and (self.current.target is not None or self.current.data_reference is not None)))
        trace = self.research.trace
        self.prev_action.setEnabled(self.trace_position > 0)
        self.next_action.setEnabled(bool(trace and 0 <= self.trace_position < len(trace.events) - 1))

        if image and self.image.format!="PE":
            self.api_action.setEnabled(False)
        self.search_action.setEnabled(True)
        self.tools.refresh()

    def _message(self, value):
        self.statusBar().showMessage(value, 5500)

    def _about(self):
        from . import __version__
        QMessageBox.about(self, "EREVOS", f"EREVOS {__version__}\nWindows PE, ELF, Mach-O, .NET, Android APK and DEX, static analysis and imported trace replay.")

    def dragEnterEvent(self, event):
        urls = event.mimeData().urls()
        if urls and (self.desktop or len(urls)==1) and all(u.isLocalFile() for u in urls):
            event.acceptProposedAction()

    def dropEvent(self, event):
        urls = event.mimeData().urls()
        if self.desktop and urls and all(u.isLocalFile() for u in urls):
            self.desktop.open_paths([u.toLocalFile() for u in urls])
            event.acceptProposedAction()
        elif len(urls) == 1 and urls[0].isLocalFile():
            self.load(urls[0].toLocalFile())
            event.acceptProposedAction()
