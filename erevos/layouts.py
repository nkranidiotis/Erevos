"""Field overrides are tied to the function, inferred record and byte offset."""
from dataclasses import replace
import re
from .naming import allowed
from . import custom,type_library

TAG=r"(?:Record_\d+|Child_\d+_[0-9a-f]+)"
FIELD=re.compile(r"    (u?int(8|16|32|64)_t) (field_[0-9a-f]+);")
KEY=re.compile(r"("+TAG+r")\.(field_[0-9a-f]+)")


def valid(key,value):
    if key=="shared":
        try:type_library.unpack(value)
        except ValueError:return False
        return True
    if key=="layout":
        try:custom.parse(value)
        except ValueError:return False
        return True
    if not isinstance(value,str) or not KEY.fullmatch(key):return False
    typ,_,name=value.partition(" ")
    return bool(re.fullmatch(r"u?int(?:8|16|32|64)_t",typ) and allowed(name)
                and not name.startswith("pad_"))


def fields(source):
    tag=None
    for i,line in enumerate(source.text.splitlines()):
        start=re.fullmatch(r"struct ("+TAG+r") \{",line)
        if start:tag=start[1]
        if line=="};":tag=None
        m=FIELD.fullmatch(line)
        if tag and m:
            yield tag+"."+m[3],m[1],i


def apply(source,values):
    if not values:return source
    if values.get("shared") and source.text and source.line_to_row:
        try:return type_library.apply(source,values["shared"])
        except ValueError as exc:
            source=replace(source,evidence=source.evidence+((source.line_to_row[0],"Type library","Binding inactive",str(exc)),))
    if values.get("layout"):
        try:source=custom.apply(source,values["layout"])
        except ValueError:pass  # A newer analysis may no longer match the saved structure.
    lines=source.text.split("\n")
    aliases={}
    hints=list(source.evidence)
    for key,typ,n in fields(source):
        if key not in values or not valid(key,values[key]):continue
        new_type,new=values[key].split()
        if typ.lstrip("u")!=new_type.lstrip("u"):continue
        tag,old=key.split(".")
        aliases[tag,old]=new
        lines[n]=f"    {new_type} {new};"
        hints.append((source.line_to_row[n],new,new_type,f"Analyst override · {key}"))
    def member(m):
        arg,first,last=m.groups()
        if last:
            tag=f"Child_{arg}_{first[6:]}"
            return "arg"+arg+"->"+first+"->"+aliases.get((tag,last),last)
        return "arg"+arg+"->"+aliases.get((f"Record_{arg}",first),first)
    result=re.sub(r"\barg(\d+)->(field_[0-9a-f]+)(?:->(field_[0-9a-f]+))?",member,"\n".join(lines))
    return replace(source,text=result,evidence=tuple(hints))


def edit(w):
    from PyQt6.QtWidgets import (QDialog,QFormLayout,QComboBox,QLineEdit,QHBoxLayout,QDialogButtonBox,
                                  QMessageBox,QLabel,QPlainTextEdit,QScrollArea,QWidget,QVBoxLayout)
    raw=w.raw_source
    va=w.focus
    entries=list(fields(raw))
    dialog=QDialog(w)
    dialog.setWindowTitle("Structure editor  /  "+w.decoder.names.get(va,hex(va)))
    outer=QVBoxLayout(dialog)
    scroll=QScrollArea()
    scroll.setWidgetResizable(True)
    content=QWidget()
    scroll.setWidget(content)
    outer.addWidget(scroll)
    dialog.resize(640,480)
    layout=QFormLayout(content)
    layout.addRow(QLabel("Edit field names and signedness. Offsets and widths stay fixed."))
    current=w.annotations.structures.get(va,{})
    if "shared" in current:
        QMessageBox.information(w,"Shared type","Detach the shared type in Edit → Shared type library before editing local fields.")
        return
    widgets=[]
    for key,typ,_ in entries:
        old=key.split(".")[1]
        actual,name=current.get(key,typ+" "+old).split()
        line=QHBoxLayout()
        types=QComboBox()
        types.addItems([typ.lstrip("u"),"u"+typ.lstrip("u")])
        types.setCurrentText(actual)
        field=QLineEdit(name)
        line.addWidget(types)
        line.addWidget(field)
        layout.addRow(key.replace(".field_","  +0x"),line)
        widgets.append((key,typ,types,field))
    definition=QPlainTextEdit()
    definition.setPlaceholderText("Record_1 Point\n0 uint32_t x\n4 uint32_t y\n8 char label[32]")
    definition.setPlainText(current.get("layout",""))
    definition.setMinimumHeight(145)
    layout.addRow(QLabel("Optional custom layout · overrides fields for one Record_N. Use Custom for a standalone type."))
    layout.addRow(definition)
    B=QDialogButtonBox.StandardButton
    buttons=QDialogButtonBox(B.Save|B.Cancel|B.Reset)
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    def reset():
        definition.clear()
        for key,typ,types,field in widgets:
            types.setCurrentText(typ)
            field.setText(key.split(".")[1])
    buttons.button(B.Reset).clicked.connect(reset)
    outer.addWidget(buttons)
    while dialog.exec()==QDialog.DialogCode.Accepted:
        updated={}
        spec=definition.toPlainText().strip()
        if spec:
            try:custom.apply(raw,spec)
            except ValueError as exc:
                QMessageBox.warning(w,"Structure editor",str(exc))
                continue
            updated["layout"]=spec
        names=set()
        for key,typ,types,field in widgets:
            tag,old=key.split(".")
            name=field.text().strip()
            value=types.currentText()+" "+name
            if (tag,name) in names or not valid(key,value) or (name.startswith("field_") and name!=old):
                QMessageBox.warning(w,"Structure editor","Choose unique C identifiers. The field_ and pad_ prefixes are reserved.")
                break
            names.add((tag,name))
            if value!=typ+" "+old:updated[key]=value
        else:
            if updated:w.annotations.structures[va]=updated
            else:w.annotations.structures.pop(va,None)
            w._save_annotations()
            w.tools.reload_notes()
            return

