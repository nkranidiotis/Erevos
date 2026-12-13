"""Function inventory, reviewed aliases and aligned function comparison."""
from collections import Counter
from difflib import SequenceMatcher
import re
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (QCheckBox,QComboBox,QDialog,QHBoxLayout,QLineEdit,
                             QSplitter,QVBoxLayout)
from .research_panel import EvidenceTable, ROLE, text, button
from .fingerprints import alignment, profile
from .naming import allowed, variable_options, apply_aliases
from . import layouts
from .decompile import decompile


def bar(layout,*widgets):
    row = QHBoxLayout()
    for w in widgets:
        row.addWidget(w)
    layout.addLayout(row)


def title(value):
    label = text(value)
    label.setObjectName("DockTitle")
    return label


def filter_list(table, needle, status=None):
    query = needle.strip().casefold()
    selected, first = table.currentItem(), None
    for i in range(table.topLevelItemCount()):
        item = table.topLevelItem(i)
        show = (not status or item.text(0)==status) and (not query or query in item.toolTip(0).casefold())
        item.setHidden(not show)
        if show and first is None:
            first = item
    if not selected or selected.isHidden():
        table.setCurrentItem(first)


class FunctionBrowser(QDialog):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.setWindowTitle("EREVOS   /   Functions and smart renaming")
        self.resize(1100,720)
        main = QVBoxLayout(self)
        self.query = QLineEdit()
        self.query.setClearButtonEnabled(True)
        self.query.setPlaceholderText("Find a name, VA, suggestion or SHA-256…")
        self.only = QCheckBox("Suggested names only")
        self.entries = list(owner.inventory.entries)
        if owner.focus in owner.decoder.names and all(p.va!=owner.focus for p in self.entries):
            extra = profile(owner.decoder,owner.focus)
            if extra:
                self.entries.insert(0,extra)
        self.counts = Counter(p.normalized for p in self.entries)
        cap = " · bounded index" if owner.inventory.limited else ""
        bar(main,title(f"Functions   /   {len(self.entries):,}{cap}"),self.query,self.only,button("Apply visible names",self.apply_visible))
        self.table = EvidenceTable(["Name","VA","Instructions","SHA-256","Shape","Suggested name"],(204,138,99,142,146))
        main.addWidget(self.table,3)
        self.hashes = text()
        self.hashes.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.hashes.setStyleSheet("font: 13px Consolas; color:#99d9d3; padding:4px;")
        main.addWidget(self.hashes)
        self.options = EvidenceTable(["Scope","Current name","Proposal","Evidence"], (100,180,216))
        main.addWidget(self.options,2)
        self.value = QLineEdit()
        self.value.setMaxLength(80)
        self.value.setPlaceholderText("Select a proposal or enter a C identifier")
        self.apply = button("Apply name",self.save)
        self.reset = button("Restore original",lambda:self.save(reset=True))
        self.jump = button("Open listing",self.navigate)
        bar(main,self.value,self.apply,self.reset,self.jump,button("Close",self.close))
        self.status = text("Review each suggestion before applying. Only local annotations change.")
        self.status.setWordWrap(True)
        main.addWidget(self.status)
        self.table.currentItemChanged.connect(self.select)
        self.options.currentItemChanged.connect(self.choose)
        self.table.itemActivated.connect(lambda *_:self.navigate())
        self.only.toggled.connect(self.search)
        self.query.textChanged.connect(self.search)
        self.value.returnPressed.connect(self.save)
        self.populate(owner.focus)

    def populate(self,focus):
        self.table.blockSignals(True)
        self.table.clear()
        selected = None
        for i,p in enumerate(self.entries):
            name = self.owner.decoder.names[p.va]
            proposal = self.proposal(p)
            short = p.normalized[:12]
            n = self.counts[p.normalized]
            item = self.table.row(name,f"{p.va:X}",str(len(p.rows)),p.digest[:14],short + (f" ×{n}" if n>1 else ""),proposal)
            item.setData(0,ROLE,i)
            item.setToolTip(0,f"{name}  {p.va:X}\n{proposal}  {p.reason}\n{p.digest}\n{p.normalized}")
            if p.va == focus:
                selected = item
        self.table.blockSignals(False)
        self.table.setCurrentItem(selected or self.table.topLevelItem(0))
        self.search()
        if not self.table.currentItem():
            self.select(None)

    def apply_visible(self):
        names=self.owner.annotations.names
        used=set(self.owner.decoder.names.values())
        count=0
        for i,p in enumerate(self.entries):
            if self.table.topLevelItem(i).isHidden():continue
            name=self.proposal(p)
            if name and allowed(name) and name not in used:
                names[p.va]=name
                used.add(name)
                count+=1
        if not count:
            self.status.setText("No eligible proposals in the visible rows.")
            return
        try:
            self.owner.annotations.save()
        except OSError as exc:
            self.status.setText(str(exc))
            return
        self.owner.tools.reload_notes()
        self.populate(self.owner.focus)
        self.status.setText(f"Applied {count} names. Use Undo in the workspace to revert the batch.")

    def proposal(self,p):
        if p.va in self.owner.annotations.names or not p.name.startswith("sub_") or not p.suggestion:
            return ""
        return f"{p.suggestion}_{p.va-self.owner.image.image_base:X}"

    def search(self,*_):
        query = self.query.text().casefold().strip()
        first = None
        for i in range(self.table.topLevelItemCount()):
            item = self.table.topLevelItem(i)
            shown = query in item.toolTip(0).casefold() and (not self.only.isChecked() or bool(item.text(5)))
            item.setHidden(not shown)
            if shown and first is None:
                first = item
        if not self.table.currentItem() or self.table.currentItem().isHidden():
            self.table.setCurrentItem(first)

    def select(self,item,*_):
        self.options.clear()
        self.jump.setEnabled(item is not None)
        self.p = None
        self.hashes.clear()
        if item is None:
            self.choose(None)
            return
        p = self.p = self.entries[item.data(0,ROLE)]
        note = "  ·  Partial" if p.bounded else ""
        self.hashes.setText(f"Bytes   {p.digest}{note}\nShape   {p.normalized}   × {self.counts[p.normalized]}")
        name = self.owner.decoder.names[p.va]
        self.raw = layouts.apply(decompile(p.rows,p.arch,name,self.owner.image),self.owner.annotations.structures.get(p.va,{}))
        opts = self.options.row("Function",name,self.proposal(p),p.reason)
        opts.setData(0,ROLE,"")
        aliases = self.owner.annotations.locals.get(p.va,{})
        for key,hint,why in variable_options(self.raw):
            opt = self.options.row("Local",aliases.get(key,key),hint if key not in aliases else "",why)
            opt.setData(0,ROLE,key)
        self.options.setCurrentItem(opts)

    def choose(self,item,*_):
        self.apply.setEnabled(item is not None)
        self.reset.setEnabled(False)
        self.value.clear()
        if item is not None and self.p:
            key = item.data(0,ROLE)
            self.value.setText(item.text(2))
            ann = self.owner.annotations
            self.reset.setEnabled(key in ann.locals.get(self.p.va,{}) if key else self.p.va in ann.names)

    def save(self,*_,reset=False):
        item = self.options.currentItem()
        if not self.p or not item:
            return
        key = item.data(0,ROLE)
        va = self.p.va
        name = self.value.text().strip()
        if not reset:
            if not allowed(name):
                self.status.setText("Enter a valid C identifier, up to 80 characters.")
                return
            used = set(self.owner.decoder.names.values()) | set(self.owner.annotations.locals.get(va,{}).values())
            if name in used or re.search(r"\b"+re.escape(name)+r"\b",self.raw.text):
                self.status.setText("Name already in use. Choose a distinct identifier.")
                return
        error = self.owner.set_alias(va,key,None if reset else name)
        if error:
            self.status.setText(error)
            return
        self.status.setText("Original restored." if reset else f"Saved {name} for this file.")
        self.populate(va)

    def navigate(self):
        if self.p:
            self.owner.code_tabs.setCurrentIndex(0)
            self.owner.go(self.p.va)
            self.accept()


class DiffBrowser(QDialog):
    def __init__(self,owner):
        super().__init__(owner)
        self.owner = owner
        r = owner.research
        self.pairs = r.pairs
        self.setWindowTitle("EREVOS   /   Function diff")
        self.resize(1280,790)
        main = QVBoxLayout(self)
        self.query = QLineEdit()
        self.query.setPlaceholderText("Find function, address or fingerprint…")
        self.query.setClearButtonEnabled(True)
        self.status = QComboBox()
        self.status.addItem(f"All functions  ({len(self.pairs)})","")
        counts = Counter(pair.status for pair in self.pairs)
        for label,n in counts.items():
            self.status.addItem(f"{label}  ({n})",label)
        self.mode = QComboBox()
        self.mode.addItems(["Assembly","Translation" if owner.decoder.is_arm or r.candidate_index.arch.startswith("ARM") else "C-like"])
        self.changed = QCheckBox("Differences only")
        self.jump = button("Open reference",self.navigate)
        bar(main,title("Function diff"),self.query,self.status,self.mode,self.changed,self.jump,button("Close",self.close))
        names = text(f"{owner.image.name}  ·  {owner.inventory.arch}     →     {r.candidate_name}  ·  {r.candidate_index.arch}")
        names.setObjectName("BuildState")
        main.addWidget(names)
        splitter = QSplitter(Qt.Orientation.Vertical)
        main.addWidget(splitter)
        self.table = EvidenceTable(["Status","Reference","Candidate","Shape","Pairing evidence"],(132,288,288,85))
        splitter.addWidget(self.table)
        self.lines = EvidenceTable(["Reference VA","Reference instruction","Δ","Candidate VA","Candidate instruction"],
                                   (128,406,38,128))
        self.lines.setStyleSheet("QTreeWidget {font:13px Consolas;}")
        splitter.addWidget(self.lines)
        splitter.setSizes([255,425])
        self.note = text()
        self.note.setWordWrap(True)
        main.addWidget(self.note)
        warning = "Partial index. " if owner.inventory.limited or r.candidate_index.limited else ""
        main.addWidget(text(warning+"Shape measures instruction patterns. Unpaired entries may be missed matches.  ≈  same normalized form, different bytes."))
        for i,pair in enumerate(self.pairs):
            a,b = pair.left,pair.right
            left = f"{owner.decoder.names[a.va]}  ·  {a.va:X}" if a else "—"
            right = f"{b.name}  ·  {b.va:X}" if b else "—"
            score = f"{pair.score:.0%}" if pair.score is not None else "—"
            item = self.table.row(pair.status,left,right,score,pair.basis)
            item.setData(0,ROLE,i)
            item.setToolTip(0,f"{left}\n{right}\n"+ "\n".join(p.digest+"\n"+p.normalized for p in (a,b) if p))
            item.setForeground(0,QColor("#f5cb86" if pair.status=="Changed" else "#98dcd4"))
        self.table.currentItemChanged.connect(self.display)
        self.changed.toggled.connect(self.display)
        self.mode.currentIndexChanged.connect(self.display)
        self.status.currentIndexChanged.connect(self.search)
        self.query.textChanged.connect(self.search)
        self.table.itemActivated.connect(lambda *_:self.navigate())
        self.lines.itemActivated.connect(self.open_line)
        self.table.setCurrentItem(self.table.topLevelItem(0))
        if not self.pairs:
            self.display()

    def search(self,*_):
        filter_list(self.table,self.query.text(),self.status.currentData())

    def source_lines(self,p,reference):
        if not p:
            return []
        name = self.owner.decoder.names[p.va] if reference else p.name
        image = self.owner.image if reference else self.owner.research.candidate_image
        src = decompile(p.rows,p.arch,name,image)
        if reference:
            src = layouts.apply(src,self.owner.annotations.structures.get(p.va,{}))
            src = apply_aliases(src,self.owner.annotations.locals.get(p.va,{}))
        return [(p.rows[i],code) for i,code in zip(src.line_to_row,src.text.splitlines())]

    def rows_for(self,pair):
        if self.mode.currentIndex()==0:
            for mode,x,y in alignment(pair):
                yield mode,x,y,x.text if x else "",y.text if y else ""
            return
        a = self.source_lines(pair.left,True)
        b = self.source_lines(pair.right,False)
        diff = SequenceMatcher(None,[t for _,t in a],[t for _,t in b])
        for kind,i,j,k,l in diff.get_opcodes():
            for n in range(max(j-i,l-k)):
                x,xt = a[i+n] if i+n<j else (None,"")
                y,yt = b[k+n] if k+n<l else (None,"")
                mode = "new" if not x else "old" if not y else "same" if kind=="equal" else "changed"
                yield mode,x,y,xt,yt

    def display(self,*_):
        self.lines.clear()
        item = self.table.currentItem()
        self.jump.setEnabled(False)
        if not item:
            self.note.setText("No matching functions.")
            return
        pair = self.pairs[item.data(0,ROLE)]
        self.jump.setEnabled(bool(pair.left))
        counts = Counter()
        caption = self.mode.currentText() if self.mode.currentIndex() else "instruction"
        self.lines.setHeaderLabels(["Reference VA",f"Reference {caption}","Δ","Candidate VA",f"Candidate {caption}"])
        for mode,x,y,xt,yt in self.rows_for(pair):
            counts[mode]+=1
            if mode=="same" and self.changed.isChecked():
                continue
            marker = {"changed":"≠","old":"−","new":"+","bytes":"≈","same":""}[mode]
            row = self.lines.row(f"{x.va:X}" if x else "",xt,marker,
                                 f"{y.va:X}" if y else "",yt)
            if x:
                row.setData(0,ROLE,x.va)
            for col,ins in ((1,x),(4,y)):
                if ins:
                    row.setToolTip(col,"\n".join(dict.fromkeys((row.text(col),ins.text,ins.raw.hex(" "),ins.reference))))
            for col in (0,1,3,4):
                if mode=="bytes":
                    row.setBackground(col,QColor("#374039"))
                elif mode=="changed" or (mode=="old" and col<2) or (mode=="new" and col>2):
                    row.setBackground(col,QColor("#522e3a" if col<2 else "#174039"))
        prefix = "Inferred C · names affect the diff. " if self.mode.currentIndex() else ""
        self.note.setText(prefix+f"{counts['changed']} changed    /    {counts['old']} removed    /    {counts['new']} added    /    "
                          f"{counts['bytes']} byte-only    /    {counts['same']} unchanged   ·   Hover for bytes. Double-click to open the reference.")

    def open_line(self,item,*_):
        va = item.data(0,ROLE)
        if va is not None:
            self.owner.code_tabs.setCurrentIndex(0)
            self.owner.go(va)
            self.accept()

    def navigate(self):
        item = self.table.currentItem()
        if item:
            pair = self.pairs[item.data(0,ROLE)]
            if pair.left:
                self.owner.code_tabs.setCurrentIndex(0)
                self.owner.go(pair.left.va)
                self.accept()

