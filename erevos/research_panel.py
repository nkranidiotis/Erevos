"""Sample-wide evidence and context from the selected listing."""
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QLineEdit, QPushButton, QTabWidget, QTreeWidget,
                             QTreeWidgetItem, QVBoxLayout, QWidget)
from PyQt6.QtGui import QColor
from .research import capability
from .chrome import icon
from .insights import findings
from .winapi import CATALOG, lookup

ROLE = Qt.ItemDataRole.UserRole
PE_DIRECTORIES = ("Exports", "Imports", "Resources", "Exceptions", "Certificates", "Relocations", "Debug",
                  "Architecture", "Global pointer", "TLS", "Load config", "Bound imports", "IAT", "Delay imports", "CLR")


def text(value=""):
    widget = QLabel(value)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    return widget


def button(label, callback, parent=None):
    item = QPushButton(label, parent)
    item.clicked.connect(callback)
    return item


class EvidenceTable(QTreeWidget):
    location_opened = pyqtSignal(object)

    def __init__(self, columns, widths=()):
        super().__init__()
        self.setHeaderLabels(columns)
        self.setUniformRowHeights(True)
        self.setAlternatingRowColors(True)
        self.setRootIsDecorated(False)
        for column, width in enumerate(widths):
            self.setColumnWidth(column, width)
        self.header().setStretchLastSection(True)
        self.itemActivated.connect(self._activated)

    def row(self, *values, location=None, parent=None):
        row = QTreeWidgetItem(self if parent is None else parent, list(values))
        row.setData(0, ROLE, location)
        for index, value in enumerate(values):
            if value:
                row.setToolTip(index, value)
        return row

    def _activated(self, row, _column):
        location = row.data(0, ROLE)
        if location is not None:
            self.location_opened.emit(location)


class ResearchPanel(QWidget):
    location_opened = pyqtSignal(object)
    trace_imported = pyqtSignal()
    trace_moved = pyqtSignal(int)
    rules_selected = pyqtSignal()
    comparison_selected = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.setObjectName("ResearchPanel")
        self.shown_trace = None
        main = QVBoxLayout(self)
        main.setContentsMargins(0, 0, 0, 0)
        main.setSpacing(0)
        self.tabs = QTabWidget()
        self.expand=QPushButton()
        self.expand.setObjectName("PaneZoom")
        self.expand.setIcon(icon("expand"))
        self.expand.setFixedSize(25,24)
        self.expand.setToolTip("Maximize research    F11")
        self.expand.setAccessibleName("Maximize research")
        self.tabs.setCornerWidget(self.expand)
        main.addWidget(self.tabs)
        self.summary = text()
        self.summary.setObjectName("BuildState")
        self.summary.setWordWrap(True)
        self.summary.hide()
        self.overview = self._tab("Overview", ["Capability", "Static interpretation", "API", "Evidence", "Jump to VA"],
                                  (114, 324, 183, 118), self.summary)
        page = self.overview.parentWidget().layout()
        controls = QHBoxLayout()
        self.mode = QComboBox()
        self.mode.addItems(["Static triage", "Review", "Network", "Local", "Hashes", "Capabilities", "Call paths", "Decoded", "Intelligence"])
        self.query = QLineEdit()
        self.query.setClearButtonEnabled(True)
        self.query.setPlaceholderText("Filter evidence, values or offsets…")
        self.tally = text()
        self.interpretation = text()
        self.interpretation.setWordWrap(True)
        self.interpretation.setStyleSheet("color:#9fe0d4;padding:3px 4px;background:#102832")
        page.insertWidget(1,self.interpretation)
        self.save_json = button("Export JSON…", lambda: None)
        self.save_json.setToolTip("Export behavior intelligence, all observations, hashes, API evidence, YARA and ATT&CK candidates")
        for control in (self.mode, self.query, self.tally, self.save_json):
            controls.addWidget(control)
        page.insertLayout(2, controls)
        self.triage = EvidenceTable(["Group","Finding","Value","Evidence","Hits","File offset"],
                                    (92,142,325,265,54))
        self.triage.location_opened.connect(self.location_opened.emit)
        page.addWidget(self.triage)
        self.paths_table=EvidenceTable(["Category","Possible behavior","Direct call path","Sites and inferred arguments"],(108,255,360))
        self.paths_table.location_opened.connect(self.location_opened.emit)
        page.addWidget(self.paths_table)
        self.paths_table.hide()
        self.assessment=None
        self.intel=EvidenceTable(["Evidence basis","Possible behavior","Review next"],(210,400))
        self.intel.setRootIsDecorated(True)
        self.intel.location_opened.connect(self.location_opened.emit)
        page.addWidget(self.intel)
        self.intel.hide()
        self.empty=QWidget()
        empty=QHBoxLayout(self.empty)
        empty.setContentsMargins(8,3,8,3)
        prompt=text("Review indexed code and strings")
        prompt.setWordWrap(True)
        empty.addWidget(prompt,1)
        self.browse_functions=QPushButton("Functions")
        self.browse_strings=QPushButton("Strings")
        for button_,glyph in ((self.browse_functions,"functions"),(self.browse_strings,"find")):
            button_.setIcon(icon(glyph))
            empty.addWidget(button_)
        page.addWidget(self.empty,1)
        self.empty.hide()
        self.lead_detail=text()
        self.lead_detail.setWordWrap(True)
        self.lead_detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lead_detail.setStyleSheet("padding:4px;color:#d4e7ef;background:#142633")
        self.lead_detail.hide()
        page.addWidget(self.lead_detail)
        self.intel.currentItemChanged.connect(self._explain)
        self.path_names=None
        self.mode.currentIndexChanged.connect(self.filter_triage)
        self.query.textChanged.connect(self.filter_triage)
        self.trace_status = text("Static evidence")
        self.import_trace = button("Import trace…", self.trace_imported.emit)
        self.previous = button("‹ Event", lambda: self.trace_moved.emit(-1))
        self.next = button("Event ›", lambda: self.trace_moved.emit(1))
        self.behavior = self._tab("Behavior", ["Source", "Finding", "Evidence"], (144, 435),
                                  self.import_trace, self.previous, self.next, self.trace_status)
        self.behavior.setRootIsDecorated(True)
        self.yara_status = text()
        self.run_rules = button("Scan rules…", self.rules_selected.emit)
        self.yara = self._tab("YARA", ["Rule", "Rule file", "String", "File offset", "Bytes"],
                              (212, 145, 105, 104), self.run_rules, self.yara_status)
        self.attack = self._tab("ATT&&CK", ["Technique or artifact", "Assessment", "Evidence"], (240, 200))
        self.attack.setRootIsDecorated(True)
        self.pe = self._tab("PE", ["Artifact", "Address or offset", "Value"], (235, 170))
        self.compare_status = text()
        self.compare_button = button("Compare with…", self.comparison_selected.emit)
        self.diff_button = button("Function diff",lambda:None)
        self.compare = self._tab("Compare", ["Artifact", "Reference", "Candidate", "Status"], (190, 220, 220),
                                 self.compare_button,self.diff_button, self.compare_status)
        self.flow_filter = QLineEdit()
        self.flow_filter.setPlaceholderText("Filter register versions, constants, merges or no path…")
        self.flow_filter.setClearButtonEnabled(True)
        self.flow_status = text()
        self.flow = self._tab("Data Flow", ["VA", "Analysis", "SSA value", "Instruction / inputs"],
                              (140, 124, 195), self.flow_filter, self.flow_status)
        self.api_filter = QLineEdit()
        self.api_filter.setPlaceholderText("Search imported Windows APIs by name, type or parameter…")
        self.api_filter.setClearButtonEnabled(True)
        self.api_status = text()
        self.all_apis = button("All SDK entries", self._catalog_mode)
        self.all_apis.setCheckable(True)
        self.api = self._tab("Windows API", ["Import", "Return", "Header", "Parameters"],
                             (218, 112, 165), self.api_filter, self.all_apis, self.api_status)
        self.api_detail = text()
        self.api_detail.setWordWrap(True)
        self.api_detail.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.api_detail.setObjectName("BuildState")
        self.api.parentWidget().layout().insertWidget(1,self.api_detail)
        self.api.currentItemChanged.connect(self._api_detail)
        self.flow_filter.textChanged.connect(lambda q:self._filter(self.flow,q))
        self.api_filter.textChanged.connect(self._api_search)
        self.set_sample(None, (), None, "")
        self.tabs.setTabText(0, "Triage")
        self.tabs.setTabIcon(0,icon("intel","#6edac6"))

    @staticmethod
    def _filter(table, query):
        needle = query.casefold().strip()
        for i in range(table.topLevelItemCount()):
            item = table.topLevelItem(i)
            item.setHidden(bool(needle) and not any(needle in item.text(k).casefold() for k in range(table.columnCount())))

    def _api_search(self, query):
        self._filter(self.api,query)
        first = next((self.api.topLevelItem(i) for i in range(self.api.topLevelItemCount())
                      if not self.api.topLevelItem(i).isHidden()),None)
        self.api.setCurrentItem(first)
        if first is None:
            self.api_detail.setText("No matching declarations.")

    def _api_detail(self, item, previous):
        self.api_detail.setText(item.toolTip(0) if item else "")

    def _catalog_mode(self, checked):
        self.all_apis.setText("Imports only" if checked else "All SDK entries")
        for index in range(len(self.api_rows),self.api.topLevelItemCount()):
            self.api.takeTopLevelItem(len(self.api_rows))
        if checked:
            imported = {item.text(0) for item in self.api_rows.values() if item.text(1) != "—"}
            for symbol,(dlls,result,args,header) in CATALOG.items():
                if symbol not in imported:
                    item = self.api.row(symbol,result,header,args or "void")
                    item.setToolTip(0, f"SDK   /   {dlls}   /   {result} {symbol}({args or 'void'})")
        self._api_search(self.api_filter.text())

    def show_api(self, va):
        self.tabs.setCurrentWidget(self.api.parentWidget())
        self.api_filter.clear()
        if va in self.api_rows:
            self.api.setCurrentItem(self.api_rows[va])
            self.api.scrollToItem(self.api_rows[va])

    def set_flow(self, rows, source):
        self.flow.clear()
        bindings=getattr(self.image,"bindings",{}).get(rows[0].va,()) if rows else ()
        incoming=getattr(self.image,"incoming_bindings",{}).get(rows[0].va,()) if rows else ()
        for caller,fact in incoming[:300]:
            name=self.decoder.names.get(caller,hex(caller))
            note=f"From {name} · {fact.bits} bits"
            if fact.origin is not None:note+=f" · source {fact.origin:#x}"
            self.flow.row(f"{fact.site:X}","Caller "+fact.role,fact.expression,note,location=("va",fact.site))
        for fact in bindings[:600]:
            api=self.image.imports.get(fact.target)
            target=api.symbol if api else self.decoder.names.get(fact.target,hex(fact.target))
            note=f"{target} · {fact.bits} bits"
            if fact.origin is not None:note+=f" · source {fact.origin:#x}"
            self.flow.row(f"{fact.site:X}","Call "+fact.role,fact.expression,note,location=("va",fact.site))
        for index, kind, value, note in source.flow[:1800]:
            va = rows[index].va
            self.flow.row(f"{va:X}",kind,value,note,location=("va",va))
        count = len(source.unreached)
        limit = " · first 1,800 facts" if len(source.flow)>1800 else ""
        self.flow_status.setText(f"No known entry path · {count} of {len(rows)} instructions{limit}")
        arm = self.image and self.image.arch in ("ARMv7","ARM32","ARM64")
        self.flow.headerItem().setText(2,"Registers" if arm else "SSA value")
        self.flow_filter.setPlaceholderText("Filter register reads and writes…" if arm else "Filter SSA values and instructions…")
        if arm:
            self.flow_status.setText(f"{self.image.arch} register accesses{limit}")
        if bindings or incoming:
            shown=min(len(bindings),600)+min(len(incoming),300)
            partial=shown<len(bindings)+len(incoming) or self.image.paths_limited
            self.flow_status.setText(self.flow_status.text()+f" · {shown} call facts"+(" (partial)" if partial else ""))
        self._filter(self.flow,self.flow_filter.text())

    def _api_list(self, decoder):
        self.api.clear()
        self.all_apis.setChecked(False)
        self.all_apis.setText("All SDK entries")
        self.api_filter.clear()
        self.api_rows = {}
        matched = 0
        if decoder:
            for api in sorted(decoder.image.imports.values(),key=lambda a:a.symbol.lower()):
                sig = lookup(api)
                sites = [a for a,kind in decoder.inbound.get(api.va,()) if kind == "call"]
                item = self.api.row(api.symbol,sig.result if sig else "—",sig.header if sig else "—",
                                    (", ".join(sig.args) or "void") if sig else "Unknown prototype",
                                    location=("va",min(sites) if sites else api.va))
                detail = capability(api)
                item.setToolTip(0,api.library + "   /   " + (sig.text if sig else api.symbol) +
                                ("   ·   "+detail[1] if detail else ""))
                self.api_rows[api.va] = item
                matched += int(bool(sig))
        self.api_status.setText(f"{matched} of {len(self.api_rows)} imports matched   /   {len(CATALOG):,} SDK prototypes")
        if self.api_rows:
            self.api.setCurrentItem(self.api.topLevelItem(0))


    def _tab(self, name, columns, widths, *widgets):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 4, 4, 4)
        if widgets:
            bar = QHBoxLayout()
            for item in widgets:
                bar.addWidget(item)
            layout.addLayout(bar)
        table = EvidenceTable(columns, widths)
        table.location_opened.connect(self.location_opened.emit)
        layout.addWidget(table)
        self.tabs.addTab(page, name)
        return table

    def set_sample(self, image, techniques, rules, error, decoder=None, entropy=()):
        self.assessment=None
        self.intel.clear()
        self.path_names=None
        self.paths_table.clear()
        self.image, self.techniques = image, techniques
        self.decoder = decoder
        self.tabs.setTabVisible(7,not image or image.format=="PE")
        self.tabs.setTabVisible(3,not image or image.format=="PE")
        self._api_list(decoder)
        self.flow_filter.clear()
        self.trace = None
        for item in (self.import_trace, self.run_rules, self.compare_button):
            item.setEnabled(image is not None)
        self.set_comparison(None)
        self.overview.clear()
        self.entropy = entropy
        self.findings = findings(decoder) if decoder else []
        self.stats = "Open or drop a file to start analysis."
        if decoder:
            self.stats = (f"{image.arch}   /   {len(decoder.starts):,} function entries   /   "
                          f"{len(image.imports):,} imports   /   {len(image.strings()):,} strings   /   "
                          f"{len(techniques)} ATT&CK candidates")
            if decoder.index_limited or image.strings_limited:
                self.stats += "   /   Partial index"
            for category, explanation, api, source, va in self.findings:
                self.overview.row(category, explanation, api, source, f"{va:X}", location=("va", va))
            if not self.findings:
                self.overview.row("Review", "No classified imports. Inspect code and strings.", "", "", "")
            if image.entry:
                self.overview.row("Entry point", "Start at the declared entry point.", "", f"{image.format} header",
                                  f"{image.entry:X}", location=("va", image.entry))
        self.fill_triage()
        self.set_rule_result(rules, error)
        if self.assessment:self.mode.setCurrentText("Intelligence")
        self.attack.clear()
        for candidate in techniques:
            group = self.attack.row(f"{candidate.id} · {candidate.label}", "Static candidate", "")
            for name, va in candidate.evidence:
                self.attack.row(name, "Observed in file", f"VA 0x{va:X}", location=("va", va), parent=group)
            group.setExpanded(True)
        if not techniques:
            self.attack.row("", "No candidates in the current rule set", "")
        self._fill_pe()
        self.update_behavior(())
        self.set_trace_position(-1)

    def fill_triage(self):
        self.triage.clear()
        self.query.clear()
        self.save_json.setEnabled(bool(self.image))
        result = getattr(self.image, "triage", None)
        self.interpretation.setVisible(bool(result))
        if result:
            counts = {key:sum(f.group==key for f in result["rows"]) for key in ("Review","Network","Local")}
            direct = sorted({cat for cat,_,_,source,_ in self.findings if source != "Import only"})
            behavior = "Call sites · " + ", ".join(direct) if direct else "No classified direct calls indexed"
            labels = ("structural flag","network string","local artifact")
            summary = "    /    ".join(f"{n} {label}" + ("" if n==1 else "s")
                                       for n,label in zip(counts.values(),labels))
            self.counts_text=f"{summary}       ·       {behavior}"
            self.interpretation.setText(self.counts_text)
            self.interpretation.setToolTip("Counts reflect unique observations per encoding. Static references do not establish execution.")
            colors = {"Review":"#f2c371","Network":"#84dcc6","Local":"#86bcff"}
            for f in result["rows"]:
                item = self.triage.row(*f.columns(), location=("file", f.offset))
                item.setForeground(0, QColor(colors[f.group]))
            for name,digest in result["hashes"].items():
                self.triage.row("Hashes", name, digest, "Whole file", "—", "—")
            if not result["rows"]:
                self.triage.row("Scope","No indicators","No matching patterns in indexed data","Safety unknown","—","—")
        self.mode.setCurrentIndex(0 if result else 5)
        self.filter_triage()

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if self.assessment and self.intel.currentItem():
            self._explain(self.intel.currentItem())

    def _explain(self,item,previous=None):
        if not item:
            self.lead_detail.hide()
            return
        root=item.parent() or item
        detail=root.text(1)+"  ·  "+root.text(2)
        self.lead_detail.setText(detail if len(detail)<=460 else detail[:459]+"…")
        self.lead_detail.setToolTip(detail)
        self.lead_detail.setVisible(self.mode.currentText()=="Intelligence" and self.height()>=250)

    def fill_intelligence(self,rules):
        from .intelligence import assess
        self.intel.clear()
        if not getattr(self.image,"triage",None):return
        if getattr(self.image,"assessed_rules",None) is rules and hasattr(self.image,"assessment"):
            self.assessment=self.image.assessment
        else:self.assessment=assess(self.image,rules,self.techniques)
        colors={"Data flow":"#84dcc6","Argument":"#86bcff","Same function":"#d6aff5","Call site":"#a4d5ef"}
        for n,lead in enumerate(self.assessment.leads):
            first=lead.evidence[0]
            parent=self.intel.row(lead.basis+" · "+lead.category,lead.explanation,lead.caveat,
                                  location=(first.space,first.address))
            parent.setForeground(0,QColor(colors.get(lead.basis,"#f2c371")))
            for ev in lead.evidence:
                self.intel.row(ev.label,ev.detail,f"{ev.space.upper()} {ev.address:#x}",parent=parent,
                               location=(ev.space,ev.address))
            if n==0:parent.setExpanded(True)
        self.filter_triage()

    def filter_triage(self, *_):
        mode = self.mode.currentText()
        capabilities = mode == "Capabilities"
        paths = mode == "Call paths"
        self.overview.setVisible(capabilities)
        intel=mode=="Intelligence"
        no_leads=bool(intel and self.assessment and not self.assessment.leads)
        self.empty.setVisible(no_leads)
        self.intel.setVisible(intel and not no_leads)
        if no_leads:
            self.browse_functions.setEnabled(bool(self.decoder and self.decoder.starts))
            self.browse_strings.setEnabled(bool(self.image.strings()))
        self.lead_detail.hide()
        self.triage.setVisible(not (capabilities or paths or intel))
        self.paths_table.setVisible(paths)
        if intel and self.assessment:
            report=self.assessment
            short=report.summary if len(report.summary)<=225 else report.summary[:224]+"…"
            self.interpretation.setText(short+"   ·   Static only")
            self.interpretation.setToolTip("\n".join((report.summary,report.scope,*report.limits)))
            needle=self.query.text().casefold().strip()
            visible=0
            for i in range(self.intel.topLevelItemCount()):
                root=self.intel.topLevelItem(i)
                items=[root]+[root.child(k) for k in range(root.childCount())]
                found=not needle or any(needle in item.text(k).casefold() for item in items for k in range(3))
                root.setHidden(not found)
                if needle and found:root.setExpanded(True)
                visible+=found
            active=self.intel.currentItem()
            if not active or (active.parent() or active).isHidden():
                active=next((self.intel.topLevelItem(i) for i in range(self.intel.topLevelItemCount())
                             if not self.intel.topLevelItem(i).isHidden()),None)
                self.intel.setCurrentItem(active)
            self._explain(active)
            if not visible and self.assessment.leads:
                self.lead_detail.setText("No matching leads. Clear the filter to see all findings.")
                self.lead_detail.show()
            self.tally.setText(f"{visible} leads"+(" · Partial" if report.limits else " · Static"))
            self.tally.setToolTip("\n".join(report.limits) or report.scope)
            return
        self.tally.setToolTip("")
        if hasattr(self,"counts_text"):
            self.interpretation.setText(self.counts_text)
            self.interpretation.setToolTip("Counts reflect unique observations per encoding. Static references do not establish execution.")
        if paths and self.decoder and self.path_names!=self.decoder.names:
            self.path_names=self.decoder.names.copy()
            self.paths_table.clear()
            for group in getattr(self.image,"paths",{}).values():
                for f in group:
                    self.paths_table.row(f.category,f.effect,f.route(self.path_names),f.detail(),
                                         location=("va",f.sites[0]))
        table = self.paths_table if paths else self.overview if capabilities else self.triage
        self._filter(table,self.query.text())
        visible = 0
        for i in range(table.topLevelItemCount()):
            item = table.topLevelItem(i)
            if mode=="Decoded":
                if not item.text(3).endswith(" token"):item.setHidden(True)
            elif not paths and not capabilities and mode != "Static triage" and item.text(0) != mode:
                item.setHidden(True)
            visible += not item.isHidden()
        partial = getattr(getattr(self,"image",None),"triage",{}).get("limited")
        if paths:partial=getattr(self.image,"paths_limited",False)
        self.tally.setText(f"{visible} rows  ·  " + ("Partial scan" if partial else "Static evidence only"))

    def update_behavior(self, rows):
        events = self.trace.events if self.trace else ()
        if self.shown_trace is not self.trace:
            self.behavior.clear()
            for index, event in enumerate(events):
                site = f"RVA {event.rva:X}" if event.rva is not None else "Event"
                self.behavior.row("Imported trace", event.event, f"{event.time_ms:,} ms · {event.source} · {site}",
                                  location=("event", index))
            self.shown_trace = self.trace
        else:
            while self.behavior.topLevelItemCount() > len(events):
                self.behavior.takeTopLevelItem(self.behavior.topLevelItemCount() - 1)
        if self.image:
            if self.mode.currentText()=="Call paths":self.filter_triage()
            paths = getattr(self.image,"paths",{}).get(rows[0].va,()) if rows else ()
            for fact in paths:
                parent=self.behavior.row("Possible "+fact.category,fact.effect,fact.route(self.decoder.names),
                                         location=("va",fact.sites[0]))
                for n,(caller,site) in enumerate(zip(fact.functions,fact.sites)):
                    name=self.decoder.names.get(caller,hex(caller))
                    dest=fact.functions[n+1] if n+1<len(fact.functions) else None
                    target=self.decoder.names.get(dest,hex(dest)) if dest is not None else fact.api
                    self.behavior.row(f"Call {n+1}",f"{name} → {target}",hex(site),parent=parent,location=("va",site))
                if fact.argument:
                    self.behavior.row("Inferred argument",fact.value,f"{fact.argument} · {fact.origin:#x}",
                                      parent=parent,location=("va",fact.origin))
                    parent.setExpanded(True)
            if paths and self.image.paths_limited:
                self.behavior.row("Scope","Partial call index · analysis or display budget reached","")
            calls, strings = [], []
            for row in rows:
                api = self.image.imports.get(row.target)
                known = capability(api) if api else None
                if known and row.flow == "call":
                    category, effect = known
                    if any(f.sites==(row.va,) for f in paths):continue
                    calls.append(("Static capability", effect, f"{category} · Listing {row.va:X}", row.va))
                elif row.data_reference is not None:
                    strings.append(("String reference", row.reference, f"Listing {row.va:X}", row.va))
            for source, effect, evidence, va in (calls + strings)[:250]:
                self.behavior.row(source, effect, evidence, location=("va", va))
            if len(calls) + len(strings) > 250:
                self.behavior.row("", "First 250 code findings for this listing", "")
            if rows and self.assessment:
                for lead in self.assessment.leads:
                    if rows[0].va not in lead.functions or lead.basis=="Call site":continue
                    first=lead.evidence[0]
                    item=self.behavior.row(lead.basis,lead.explanation,lead.caveat,location=(first.space,first.address))
                    for ev in lead.evidence:
                        self.behavior.row(ev.label,ev.detail,hex(ev.address),parent=item,location=(ev.space,ev.address))
            for index, technique in enumerate(self.techniques):
                self.behavior.row("Sample ATT&CK", f"{technique.id} · {technique.label}", "File-level candidate only",
                                  location=("technique", index))
        if not self.behavior.topLevelItemCount():
            self.behavior.row("", "No behavior evidence in this listing.", "")

    def set_trace_position(self, index):
        count = len(self.trace.events) if self.trace else 0
        self.previous.setEnabled(index > 0)
        self.next.setEnabled(0 <= index < count - 1)
        self.trace_status.setText(f"Imported event {index + 1:,} of {count:,}" if count else "Static evidence")
        if 0 <= index < count:
            row = self.behavior.topLevelItem(index)
            self.behavior.setCurrentItem(row)
            self.behavior.scrollToItem(row)

    def set_rule_result(self, result, error=""):
        self.rule_result = result
        self.fill_intelligence(result)
        self.yara.clear()
        count = f"{result.matches} YARA matches" if result else "YARA unavailable"
        self.tabs.setTabToolTip(0,self.stats+" · "+count)
        self.summary.setText(f"{self.stats}   /   {count}     ·     Static only. Double-click to inspect." if self.image else self.stats)
        if not result:
            self.yara_status.setText(error[:450] if error else "Open a PE to run bundled rules.")
            return
        limited = " · Result list limited" if result.limited else ""
        self.yara_status.setText(f"Matching rules: {result.matches:,} · {', '.join(result.sources)}{limited}")
        for hit in result.hits:
            offset = f"0x{hit.offset:X}" if hit.offset is not None else "—"
            size = str(hit.size) if hit.size is not None else "—"
            self.yara.row(hit.name, hit.source, hit.identifier, offset, size,
                          location=("file", hit.offset) if hit.offset is not None else None)

    def _fill_pe(self):
        self.pe.clear()
        image = self.image
        if not image:
            return
        self.tabs.setTabText(4,image.format)
        self.pe.row("File", "", image.name)
        for note in getattr(image,"notes",()):
            self.pe.row("Coverage","",note)
        for lib in getattr(image,"dependencies",()):
            self.pe.row("Dependency","",lib)
        self.pe.row("SHA-256", "", image.sha256)
        self.pe.row("Architecture", "", f"{image.arch} (0x{image.machine:04X})")
        self.pe.row("Image base", f"0x{image.image_base:X}", "")
        if image.entry:
            self.pe.row("Entry point", f"RVA 0x{image.entry_rva:X}", "", location=("va", image.entry))
        for c in getattr(image,"classes",()):
            self.pe.row("Class · "+c.name,f"VA {c.hierarchy:X}","MSVC hierarchy",location=("va",c.hierarchy))
            for b in c.bases:
                self.pe.row(f"{b.parent} → {b.name}",f"VA {b.descriptor:X}",b.location,location=("va",b.descriptor))
        for cls,addr,methods,delta in getattr(image,"vtables",()):
            self.pe.row(f"MSVC · {cls}",f"VA {addr:X}",f"{len(methods)} vtable entries · object offset {delta}",location=("va",addr))
            for slot, method in enumerate(methods):
                self.pe.row(f"    {cls} [{slot}]",f"VA {method:X}","Open virtual method",location=("va",method))
        for name, value, count, offset in self.entropy:
            self.pe.row(f"Entropy · {name}", f"File 0x{offset:X}",
                        f"{'▰'*round(value)}{'▱'*(8-round(value))}  {value:.2f} bits/byte · first {count:,} bytes",
                        location=("file", offset))
        for section in image.sections:
            loc = ("file", section.raw_offset) if section.raw_offset else None
            self.pe.row(f"Section {section.name}", f"RVA 0x{section.rva:X}", f"{section.mapped_size:,} mapped bytes", location=loc)
        for index, name in enumerate(PE_DIRECTORIES):
            address, length = image.directory(index)
            if length and address:
                loc = ("file", address) if index == 4 else ("va", image.image_base + address)
                self.pe.row(name, f'{"File" if index == 4 else "RVA"} 0x{address:X}', f"{length:,} bytes", location=loc)

    def set_comparison(self, result, candidate="", error=""):
        self.candidate_name = candidate
        self.candidate_index = None
        self.pairs = ()
        self.candidate_image = None
        if result:
            result,self.candidate_index,self.pairs,self.candidate_image = result
        self.comparison = result
        self.diff_button.setEnabled(bool(self.pairs))
        self.compare.clear()
        if error:
            self.compare_status.setText(error[:450])
        elif result:
            self.compare_status.setText(f"{candidate} · {'Same SHA-256' if result.identical else 'Different SHA-256'}")
            from collections import Counter
            counts = Counter(p.status for p in self.pairs)
            self.compare.row("Functions",str(len(self.inventory.entries)),str(len(self.candidate_index.entries)),
                             " · ".join(f"{n} {name}" for name,n in counts.items()))
            self.compare.row("SHA-256", result.reference, result.candidate, "Identical" if result.identical else "Different")
            for row in result.sections:
                self.compare.row(row.name, row.reference, row.candidate, row.status)
            for name, shared, reference_only, candidate_only, overlap in result.metrics:
                score = f"{overlap:.1%} overlap" if overlap is not None else "No entries"
                self.compare.row(name, f"{reference_only:,} unique", f"{candidate_only:,} unique", f"{shared:,} shared · {score}")
        else:
            self.compare_status.setText("Choose a candidate PE." if self.image else "Open a reference PE.")

