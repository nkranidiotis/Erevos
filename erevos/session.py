"""Atomic notes and bounded per-document edit history."""
import json
from pathlib import Path
from PyQt6.QtCore import QIODevice, QSaveFile, QStandardPaths
from .naming import TOKEN, allowed
from .layouts import valid

FIELDS = ("names","comments","prototypes","locals","bookmarks","colors","structures")
COLORS = {"Amber":"#f2c371","Mint":"#84dcc6","Blue":"#86bcff","Rose":"#ff9aaa","Violet":"#cfadff"}


def atomic_write(path,body):
    path = Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    output = QSaveFile(str(path))
    if not output.open(QIODevice.OpenModeFlag.WriteOnly):
        raise OSError(output.errorString())
    if output.write(body)!=len(body):
        output.cancelWriting()
        raise OSError(output.errorString())
    if not output.commit():
        raise OSError(output.errorString())


class AnnotationStore:
    def __init__(self,sha256,folder=None):
        root = folder or QStandardPaths.writableLocation(QStandardPaths.StandardLocation.AppLocalDataLocation)
        self.path = Path(root)/"annotations"/f"{sha256}.json"
        for field in FIELDS:
            setattr(self,field,{})
        self.past,self.future = [],[]
        self.head = self.encode()
        self.changed = None
        self.isolated = False

    def encode(self):
        data = {field:{f"{va:X}":v for va,v in getattr(self,field).items()} for field in FIELDS}
        body = json.dumps(data,ensure_ascii=False,separators=(",",":")).encode()
        if len(body)>1024*1024:
            raise OSError("Annotation file exceeds the 1 MiB limit.")
        return body

    def restore(self,data):
        if not isinstance(data,dict):
            raise ValueError("Invalid annotation file.")
        parsed = {}
        for field in FIELDS:
            values = data.get(field,{})
            if not isinstance(values,dict):
                raise ValueError("Invalid annotations.")
            parsed[field]={}
            for key,v in values.items():
                addr = int(key,16)
                if not 0<=addr<1<<64:
                    raise ValueError("Invalid address.")
                if field=="structures":
                    if not isinstance(v,dict) or not all(valid(k,item) for k,item in v.items()):
                        raise ValueError("Invalid structure override.")
                elif field=="locals":
                    if not isinstance(v,dict):
                        raise ValueError("Invalid local aliases.")
                    v = {k:n for k,n in v.items() if TOKEN.fullmatch(k) and isinstance(n,str) and allowed(n)}
                elif not isinstance(v,str) or (field=="colors" and v not in COLORS):
                    raise ValueError("Invalid annotation value.")
                parsed[field][addr]=v
        for field,items in parsed.items():
            setattr(self,field,items)
        self.head=self.encode()

    def load(self):
        if not self.path.exists():
            return
        with self.path.open("rb") as stream:
            raw=stream.read(1024*1024+1)
        if len(raw)>1024*1024:
            raise ValueError("Annotation file exceeds the 1 MiB limit.")
        self.restore(json.loads(raw))

    def save(self):
        try:
            body=self.encode()
            if body==self.head:
                return
            if not self.isolated:
                atomic_write(self.path,body)
        except OSError:
            self.restore(json.loads(self.head))
            raise
        self.past.append(self.head)
        self.future.clear()
        while len(self.past)>100 or sum(map(len,self.past))>8*1024*1024:
            self.past.pop(0)
        self.head=body
        if self.changed:
            self.changed()

    def step(self,redo=False):
        src,dest = (self.future,self.past) if redo else (self.past,self.future)
        if not src:
            return False
        if not self.isolated:
            atomic_write(self.path,src[-1])
        dest.append(self.head)
        self.restore(json.loads(src.pop()))
        if self.changed:
            self.changed()
        return True

