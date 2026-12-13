"""Interactive control flow for the current linear listing."""
from PyQt6.QtCore import QPointF, Qt, pyqtSignal
from PyQt6.QtGui import QBrush, QColor, QFont, QPainter, QPainterPath, QPen, QPolygonF
from PyQt6.QtWidgets import QGraphicsScene, QGraphicsView


class FlowView(QGraphicsView):
    selected = pyqtSignal(object)

    def __init__(self):
        super().__init__()
        self.setScene(QGraphicsScene(self))
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(self.DragMode.ScrollHandDrag)
        self.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignHCenter)
        self.setToolTip("Click a line to select it. Drag to pan. Ctrl + wheel to zoom.")
        self.nodes = {}
        self.active = None

    def wheelEvent(self, event):
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
            if .28 < self.transform().m11() * factor < 2.4:
                self.scale(factor, factor)
        else:
            super().wheelEvent(event)

    def mousePressEvent(self, event):
        item = self.itemAt(event.position().toPoint())
        if item and item.data(0) is not None and event.button() == Qt.MouseButton.LeftButton:
            self.selected.emit(item.data(0))
            return
        super().mousePressEvent(event)

    def highlight(self, va, center=False):
        if self.active is not None:
            self.active.setPen(QPen(QColor("#406172"), 1))
        self.active = self.nodes.get(va)
        if self.active is not None:
            self.active.setPen(QPen(QColor("#f4ca83"), 2))
            if center:
                self.centerOn(self.active)

    def draw_blocks(self, rows, blocks, va):
        scene = self.scene()
        scene.clear()
        self.resetTransform()
        self.active = None
        self.nodes.clear()
        font = QFont("Consolas")
        font.setPixelSize(13)

        def label(value, x, y, color, address):
            item = scene.addSimpleText(value, font)
            item.setPos(x, y)
            item.setBrush(QBrush(QColor(color)))
            item.setData(0, address)
            item.setCursor(Qt.CursorShape.PointingHandCursor)
            return item

        # Display a window around the selected block for exceptionally large listings.
        selected = next((i for i, b in enumerate(blocks) if b.start <= va < b.end), 0)
        first = max(0, min(selected - 40, len(blocks) - 80))
        shown = blocks[first:first + 80]
        y = 16
        if len(blocks) > 80:
            label(f"Blocks {first + 1}–{first + 80} of {len(blocks)} · see CFG for all", 12, y, "#f1ca86", va)
            y += 28
        positions = {}
        indices = {r.va: i for i, r in enumerate(rows)}
        for b in shown:
            chunk = rows[indices[b.start]:indices.get(b.end, len(rows))]
            height = 36 + 19 * min(len(chunk), 7)
            positions[b.start] = (y, height)
            box = scene.addRect(0, y, 352, height, QPen(QColor("#406172")), QBrush(QColor("#142a37")))
            box.setData(0, b.start)
            for row in chunk:
                self.nodes[row.va] = box
            label(f"{b.start:08X}    ·    {len(chunk)} instructions", 12, y + 6, "#95e0d3", b.start)
            lines = chunk if len(chunk) <= 7 else (*chunk[:4], None, *chunk[-2:])
            if len(chunk) > 7 and any(r.va == va for r in chunk[4:-2]):
                lines = (*chunk[:2], None, rows[indices[va]], None, *chunk[-2:])
            for k, row in enumerate(lines):
                if row is None:
                    label("… see Listing", 12, y+28+19*k, "#93a9b5", chunk[4].va)
                    continue
                value = row.text if not row.reference else f"{row.mnemonic}  {row.reference.rsplit('!',1)[-1]}"
                label(value[:44], 12, y+28+19*k, "#f1ca86" if row.flow != "fallthrough" else "#e2edf2",
                      row.va).setToolTip(row.text + "\n" + row.pseudo)
            y += height + 42

        for i, b in enumerate(shown):
            y, h = positions[b.start]
            for j, target in enumerate(b.successors):
                if target not in positions:
                    label(f"→ {target:X}  outside view", 4, y+h+7, "#f1ca86", target)
                    continue
                dest = positions[target][0]
                color = QColor("#efaa82" if j else "#77d6c6")
                x = 245 if j else 108
                path = QPainterPath(QPointF(x, y+h))
                if dest != y+h+42:
                    lane = 370 + 7*(i % 5) if dest > y else -18 - 7*(i % 5)
                    path.lineTo(x, y+h+15)
                    path.lineTo(lane, y+h+15)
                    path.lineTo(lane, dest-13)
                    path.lineTo(x, dest-13)
                path.lineTo(x, dest-6)
                scene.addPath(path, QPen(color, 1.6))
                scene.addPolygon(QPolygonF([QPointF(x-4,dest-7), QPointF(x+4,dest-7), QPointF(x,dest)]),
                                 QPen(color), QBrush(color))
                if len(b.successors) == 2:
                    label("false" if j else "true", x+6, y+h+18, color.name(), target)
        scene.setSceneRect(scene.itemsBoundingRect().adjusted(-20,-14,20,20))
        self.highlight(va, True)

