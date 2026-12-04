"""Dark cybersecurity theme: deep navy / charcoal surfaces with a teal accent."""

from __future__ import annotations

BG = "#0b1220"
SURFACE = "#111a2e"
SURFACE_2 = "#16213a"
BORDER = "#22304d"
TEXT = "#e6edf7"
MUTED = "#8ea0bf"
ACCENT = "#14b8a6"
ACCENT_HOVER = "#2dd4bf"
DANGER = "#ef4444"
WARNING = "#f59e0b"
SUCCESS = "#22c55e"
INFO = "#38bdf8"

SEVERITY_COLORS = {
    "CRITICAL": "#f43f5e",
    "HIGH": DANGER,
    "MEDIUM": WARNING,
    "LOW": INFO,
    "INFO": MUTED,
}

STYLESHEET = f"""
* {{ font-family: "Segoe UI", "Inter", sans-serif; font-size: 10pt; color: {TEXT}; }}
QMainWindow, QWidget#page, QStackedWidget {{ background: {BG}; }}
QWidget {{ background: transparent; }}
QDialog, QMessageBox, QFileDialog {{ background: {SURFACE}; }}
QToolTip {{ background: {SURFACE_2}; color: {TEXT}; border: 1px solid {BORDER}; padding: 4px; }}

QListWidget#sidebar {{
    background: {SURFACE}; border: none; border-right: 1px solid {BORDER};
    padding: 8px 6px; outline: none;
}}
QListWidget#sidebar::item {{ padding: 10px 14px; margin: 2px 0; border-radius: 8px; color: {MUTED}; }}
QListWidget#sidebar::item:hover {{ background: {SURFACE_2}; color: {TEXT}; }}
QListWidget#sidebar::item:selected {{
    background: rgba(20, 184, 166, 0.16); color: {ACCENT_HOVER}; border-left: 3px solid {ACCENT};
}}
QLabel#brand {{ font-size: 15pt; font-weight: 700; color: {TEXT}; padding: 16px 14px 2px 14px; }}
QLabel#brandSub {{ color: {ACCENT}; font-size: 8.5pt; padding: 0 14px 12px 14px; letter-spacing: 1px; }}

QLabel#h1 {{ font-size: 18pt; font-weight: 700; }}
QLabel#h2 {{ font-size: 12pt; font-weight: 600; color: {TEXT}; }}
QLabel#muted {{ color: {MUTED}; }}
QLabel#statValue {{ font-size: 20pt; font-weight: 700; color: {ACCENT_HOVER}; }}
QLabel#banner {{
    background: rgba(245, 158, 11, 0.12); border: 1px solid {WARNING}; border-radius: 8px; padding: 8px 12px;
}}
QLabel#advisory {{
    background: rgba(56, 189, 248, 0.10); border: 1px solid {INFO}; border-radius: 8px; padding: 8px 12px;
}}

QFrame#card {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 12px; }}
QFrame#card[tone="success"] {{ border: 1px solid {SUCCESS}; background: rgba(34, 197, 94, 0.07); }}
QFrame#card[tone="warning"] {{ border: 1px solid {WARNING}; background: rgba(245, 158, 11, 0.07); }}
QFrame#card[tone="danger"] {{ border: 1px solid {DANGER}; background: rgba(239, 68, 68, 0.07); }}
QFrame#card[tone="info"] {{ border: 1px solid {INFO}; background: rgba(56, 189, 248, 0.07); }}
QFrame#dropZone {{
    background: {SURFACE}; border: 2px dashed {BORDER}; border-radius: 16px; min-height: 170px;
}}
QFrame#dropZone[active="true"] {{ border: 2px dashed {ACCENT}; background: rgba(20, 184, 166, 0.08); }}

QPushButton {{
    background: {SURFACE_2}; border: 1px solid {BORDER}; border-radius: 8px; padding: 7px 14px;
}}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton:pressed {{ background: {BORDER}; }}
QPushButton:disabled {{ color: #55637d; border-color: #1a2540; }}
QPushButton#primary {{ background: {ACCENT}; color: #04211e; border: none; font-weight: 600; }}
QPushButton#primary:hover {{ background: {ACCENT_HOVER}; }}
QPushButton#primary:disabled {{ background: #1f3b44; color: #5d7a80; }}
QPushButton#danger {{ background: transparent; color: {DANGER}; border: 1px solid {DANGER}; }}
QPushButton#danger:hover {{ background: rgba(239, 68, 68, 0.15); }}

QLineEdit, QPlainTextEdit, QTextEdit, QComboBox, QSpinBox {{
    background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 6px; padding: 6px;
    selection-background-color: {ACCENT}; selection-color: #04211e;
}}
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus {{ border-color: {ACCENT}; }}
QComboBox QAbstractItemView {{ background: {SURFACE}; border: 1px solid {BORDER}; }}
QPlainTextEdit#log {{ font-family: "Cascadia Mono", "Consolas", monospace; font-size: 9pt; }}

QTableWidget, QListWidget {{
    background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 8px;
    gridline-color: {BORDER}; alternate-background-color: {SURFACE_2};
}}
QTableWidget::item:selected, QListWidget::item:selected {{ background: rgba(20, 184, 166, 0.25); }}
QHeaderView::section {{
    background: {SURFACE_2}; color: {MUTED}; border: none; border-bottom: 1px solid {BORDER};
    padding: 6px; font-weight: 600;
}}
QTableCornerButton::section {{ background: {SURFACE_2}; border: none; }}

QProgressBar {{
    background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 6px; text-align: center; height: 18px;
}}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 5px; }}
QCheckBox::indicator, QRadioButton::indicator {{ width: 16px; height: 16px; }}
QGroupBox {{
    border: 1px solid {BORDER}; border-radius: 10px; margin-top: 14px; padding: 12px 10px 10px 10px;
    background: {SURFACE};
}}
QGroupBox::title {{ subcontrol-origin: margin; left: 12px; padding: 0 6px; color: {ACCENT}; font-weight: 600; }}
QScrollArea {{ border: none; background: transparent; }}
QScrollBar:vertical {{ background: transparent; width: 10px; }}
QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 5px; min-height: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ height: 0; width: 0; }}
QSplitter::handle {{ background: {BORDER}; }}
QStatusBar {{ background: {SURFACE}; color: {MUTED}; border-top: 1px solid {BORDER}; }}
"""
