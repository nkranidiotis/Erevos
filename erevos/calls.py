"""One-hop, navigable call graph, centered on the current listing."""
from collections import defaultdict
from PyQt6.QtCore import Qt, QPointF
from PyQt6.QtGui import QBrush, QColor, QFont, QPainterPath, QPen, QPolygonF
from .graph import FlowView
from .winapi import lookup


def neighbors(decoder, start, rows):
    callers, callees = defaultdict(list), defaultdict(list)
    for address, kind in sorted(decoder.inbound.get(start, ())):
        if kind == "call":
            callers[decoder.containing(address)].append(address)
    for row in rows:
        if row.flow == "call":
            callees[row.target].append(row.va)
    return callers, callees


class CallView(FlowView):
    def __init__(self):
        super().__init__()
        self.setToolTip("Click a function to explore it. Click an import to inspect the call. Ctrl + wheel zooms.")
        self.targets = {}

    def draw_calls(self, decoder, start, rows):
        scene = self.scene()
        scene.clear()
        self.targets.clear()
        self.resetTransform()
        if start is None:
            return
        callers, callees = neighbors(decoder, start, rows)
        font = QFont("Consolas")
        font.setPixelSize(12)
        names = decoder.names

        def label(x,y,value,color,va=None,tip=""):
            item = scene.addSimpleText(value, font)
            item.setPos(x,y)
            item.setBrush(QBrush(QColor(color)))
            if va is not None:
                item.setData(0,va)
                item.setCursor(Qt.CursorShape.PointingHandCursor)
                item.setToolTip(tip)
            return item

        def node(x,y,name,detail,color,va,tip):
            box = scene.addRect(x,y,184,52,QPen(QColor(color),1.4),QBrush(QColor("#162e39")))
            box.setData(0,va)
            box.setCursor(Qt.CursorShape.PointingHandCursor)
            box.setToolTip(tip)
            label(x+9,y+8,name if len(name)<=22 else name[:21]+"…",color,va,tip)
            label(x+9,y+28,detail,"#c6d6de",va,tip)

        def arrow(x,src,dst,color):
            path = QPainterPath(QPointF(x,src))
            path.cubicTo(x+23,src,x+23,dst,x+40,dst)
            scene.addPath(path,QPen(QColor(color),1.25))
            tri = QPolygonF([QPointF(x+40,dst-3),QPointF(x+46,dst),QPointF(x+40,dst+3)])
            scene.addPolygon(tri,QPen(QColor(color)),QBrush(QColor(color)))

        height = max(1,min(64,max(len(callers),len(callees))))*68
        middle = min((height-68)/2, 136)+45
        title = names.get(start, f"sub_{start:X}")
        label(230,10,"CURRENT FUNCTION","#f3ce88")
        node(230,middle,title,f"0x{start:X}","#f3ce88",start,title+"\nOpen listing")
        for group,x,header,color in ((callers,0,"CALLERS","#88d3cc"),(callees,460,"CALLEES","#91bdfa")):
            cap = f"64 of {len(group)}" if len(group)>64 else str(len(group))
            label(x,10,f"{header}   /   {cap}",color)
            if not group:
                label(x,middle+12,"No indexed calls","#87a1af")
            for pos,(target,sites) in enumerate(list(group.items())[:64]):
                y = 45 + pos*68
                api = decoder.image.imports.get(target)
                proto = lookup(api)
                dest = sites[0] if api or target is None or not decoder.is_code(target) else target
                name = api.symbol if api else names.get(target, f"sub_{target:X}" if target is not None else "Indirect call")
                detail = "Import" if api else f"{target:X}" if target is not None else "Unresolved"
                paths=getattr(decoder.image,"paths",{}).get(target,())
                roles=list(dict.fromkeys(f.category for f in paths))
                if roles and not api:detail=roles[0]+(" +" if len(roles)>1 else "")
                hint = (proto.text if proto else name) + "\nSites: " + ", ".join(f"{a:X}" for a in sites[:12])
                if paths:
                    hint+="\n"+"\n".join(f.route(names)+" · "+f.detail() for f in paths[:4])
                self.targets[dest] = (target, sites[0])
                node(x,y,name,f"{detail}  × {len(sites)}",color,dest,hint)
                if x:
                    arrow(414,middle+26,y+26,color)
                else:
                    arrow(184,y+26,middle+26,color)
        label(0,height+56,"Indexed callers  /  selected listing calls  ·  Click to navigate  ·  Ctrl + wheel to zoom","#a1bac3")
        scene.setSceneRect(scene.itemsBoundingRect().adjusted(-12,-10,12,10))
        scale = max(.55,min(1.0,(self.viewport().width()-12)/scene.sceneRect().width()))
        self.scale(scale,scale)
        self.verticalScrollBar().setValue(self.verticalScrollBar().minimum())

