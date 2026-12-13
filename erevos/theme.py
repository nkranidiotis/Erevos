
"""Palette and the original EREVOS skull motif for the desktop shell."""

from pathlib import Path
import sys

from PyQt6.QtCore import Qt
from PyQt6.QtGui import QPainter, QPixmap
from PyQt6.QtWidgets import QLabel

ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
ASSETS = ROOT / "assets"
MONO = "Consolas"

QSS = """
    QWidget { background:#101720; color:#d5dfe9; font-family:"Segoe UI"; font-size:13px; }
    QLabel {background:transparent;}
    QFrame#BrandBar {background:#151f2b;border-bottom:1px solid #2c3949;}
    QLabel#Wordmark {font-family:Consolas;font-weight:700;font-size:19px;color:#f2f5ef;letter-spacing:2px;}
    QLabel#SampleName,QLabel#BuildState {color:#81dccc;font-family:Consolas;padding:0 6px;}
    QLabel#Muted,QLabel#ToolbarHint {color:#a7b7c8;}
    QFrame#StartCard {background:#151f2b;border:1px solid #324457;border-top:2px solid #64dac6;border-radius:6px;}
    QLabel#Overline {font: bold 13px Consolas;color:#6bdac5;letter-spacing:2px;}
    QLabel#Hero {font-size:30px;font-weight:600;color:#f0f5fb;}
    QLabel#Formats {font-family:Consolas;color:#92a7bb;background:#131c26;border-top:1px solid #293747;padding:14px;}
    QFrame#StartCard QPushButton {padding:8px 18px;font-weight:600;}
    QFrame#PaneBar {background:#1b2735;border-bottom:1px solid #2d3b4b;}
    QLabel#DockTitle {color:#dce7f1;font-weight:600;font-size:13px;padding:2px;}
    QMenuBar {background:transparent;border:none;}
    QMenuBar::item {padding:5px 8px;background:transparent;}
    QMenuBar::item:selected,QMenu::item:selected {background:#294853;color:#fff;}
    QMenu {background:#182431;border:1px solid #3b5064;padding:4px;}
    QMenu::item {padding:6px 26px 6px 12px;}
    QMenu::separator {height:1px;background:#354556;margin:4px;}
    QMenu::item:disabled {color:#708194;}
    QToolBar {background:#121c27;border:0;border-bottom:1px solid #303d4e;spacing:3px;padding:3px 6px;}
    QToolBar::separator {background:#374556;width:1px;margin:4px 5px;}
    QPushButton,QToolButton {background:#202e3d;color:#d4dfeb;border:1px solid #36495c;padding:4px 9px;border-radius:3px;}
    QToolButton,QPushButton#Quiet,QPushButton#PaneZoom {background:transparent;border:1px solid transparent;padding:4px 6px;}
    QPushButton:hover,QToolButton:hover {background:#2b4154;border-color:#44617a;color:white;}
    QPushButton:pressed,QToolButton:pressed,QToolButton:checked {background:#254c53;}
    QPushButton:focus,QToolButton:focus,QComboBox:focus {border:1px solid #69cbbf;}
    QPushButton#Primary {background:#6edac6;border:1px solid #6edac6;color:#0b2423;font-weight:600;}
    QPushButton#Primary:hover {background:#99eedb;}
    QPushButton#PaneZoom {padding:1px;}
    QPushButton#PaneZoom:hover,QPushButton#Quiet:hover {background:#2c4255;}
    QPushButton:disabled,QToolButton:disabled,QPushButton#Primary:disabled {color:#738699;background:transparent;border-color:transparent;}
    QSplitter::handle {background:#263342;width:4px;height:4px;}
    QSplitter::handle:hover {background:#59bbac;}
    QLineEdit,QComboBox,QTreeWidget,QTableView,QPlainTextEdit,QTextEdit,QListWidget {
        background:#0f1721;color:#dae5f0;border:1px solid #263647;alternate-background-color:#121d29;
        selection-background-color:#204d57;selection-color:#f6fffe;gridline-color:#263545;
    }
    QLineEdit,QComboBox {padding:4px 7px;border-radius:3px;border-color:#33465a;}
    QLineEdit:focus,QComboBox:hover {border-color:#67c9bd;}
    QLineEdit:disabled {color:#8395a6;}
    QPlainTextEdit,QTableView,QTreeWidget#Symbols,QLineEdit#Address {font-family:Consolas;font-size:14px;}
    QPlainTextEdit {padding:3px;}
    QTreeWidget::item {min-height:21px;}
    QTreeWidget::item:hover,QTableView::item:hover {background:#213142;}
    QTreeWidget::item:selected,QTableView::item:selected {background:#204952;color:#ecfffa;}
    QHeaderView::section {background:#172331;color:#a8bdd1;font-weight:600;border:0;
        padding:4px 6px;border-right:1px solid #293849;border-bottom:1px solid #334455;}
    QTabWidget::pane {border:0;background:#0f1721;}
    QTabBar {background:#121c27;}
    QTabBar::tab {background:#121c27;color:#9eb0c4;border:0;padding:5px 10px;border-bottom:2px solid transparent;}
    QTabBar::tab:hover {background:#1b2b3b;color:white;}
    QTabBar::tab:selected {background:#1c2d3b;color:#83e5d3;border-bottom-color:#68d5c1;}
    QTabWidget#Documents QTabBar#Files::tab {padding:6px 12px;background:#101720;border-right:1px solid #2b3847;}
    QTabWidget#Documents QTabBar#Files::tab:selected {background:#203142;color:#e3f5f2;border-top:2px solid #6dd6c3;border-bottom:0;}
    QStatusBar {background:#152331;color:#a9bfce;border-top:1px solid #2a3949;}
    QStatusBar::item {border:0;}
    QStatusBar QLabel {font-family:Consolas;color:#a4bfce;padding:0 5px;}
    QScrollBar:vertical {width:11px;background:#111b26;margin:0;}
    QScrollBar:horizontal {height:11px;background:#111b26;margin:0;}
    QScrollBar::handle {background:#394e62;border-radius:3px;min-width:22px;min-height:22px;}
    QScrollBar::handle:hover {background:#56758d;}
    QScrollBar::add-line,QScrollBar::sub-line {width:0;height:0;}
    QScrollBar::add-page,QScrollBar::sub-page {background:none;}
    QToolTip {color:#e6f0fa;background:#213448;border:1px solid #516981;padding:4px;}
"""


def skull(size, opacity=1.0):
    source = QPixmap(str(ASSETS / "skull.png"))
    label = QLabel()
    if source.isNull():
        label.setText("E")
        return label
    width, height = source.width(), source.height()
    mark = source.copy(int(width * .23), int(height * .104), int(width * .54), int(height * .63))
    mark = mark.scaled(size, size, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
    rendered = QPixmap(mark.size())
    rendered.fill(Qt.GlobalColor.transparent)
    painter = QPainter(rendered)
    painter.setOpacity(opacity)
    painter.drawPixmap(0, 0, mark)
    painter.end()
    label.setPixmap(rendered)
    label.setAlignment(Qt.AlignmentFlag.AlignCenter)
    return label
