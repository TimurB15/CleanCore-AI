"""Shared UI helpers: background tasks, dialogs, small widgets and duck-typed accessors."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QThread, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QHeaderView,
    QLabel,
    QMessageBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

log = logging.getLogger(__name__)
ProgressFn = Callable[[str, int], None]


class Task(QThread):
    """Run ``fn(progress)`` off the GUI thread. Signals are delivered to the GUI thread (queued)."""

    progress = Signal(str, int)
    succeeded = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[[ProgressFn], Any], parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._fn = fn

    def _emit_progress(self, message: str, percent: int) -> None:
        self.progress.emit(str(message), int(percent))

    def run(self) -> None:
        try:
            result = self._fn(self._emit_progress)
        except Exception as exc:  # surfaced in the UI, never crashes the app
            log.exception("background task failed")
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.succeeded.emit(result)


# ---- dialogs (module-level so tests can monkeypatch them) --------------------------------------------


def message_box(
    parent: QWidget | None,
    icon: QMessageBox.Icon,
    title: str,
    text: str,
    buttons: QMessageBox.StandardButton = QMessageBox.StandardButton.Ok,
    default: QMessageBox.StandardButton = QMessageBox.StandardButton.NoButton,
) -> QMessageBox:
    """A message box that always renders ``text`` literally (file names / AI text may contain HTML)."""
    box = QMessageBox(icon, str(title), str(text), buttons, parent)
    box.setTextFormat(Qt.TextFormat.PlainText)
    if default != QMessageBox.StandardButton.NoButton:
        box.setDefaultButton(default)
    return box


def confirm(parent: QWidget | None, title: str, text: str) -> bool:
    box = message_box(
        parent,
        QMessageBox.Icon.Question,
        title,
        text,
        QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No,
    )
    return box.exec() == QMessageBox.StandardButton.Yes


def notify(parent: QWidget | None, title: str, text: str, error: bool = False) -> None:
    icon = QMessageBox.Icon.Warning if error else QMessageBox.Icon.Information
    message_box(parent, icon, title, text).exec()


def open_path(path: str | Path) -> bool:
    p = Path(path)
    if not p.exists():
        return False
    return QDesktopServices.openUrl(QUrl.fromLocalFile(str(p)))


# ---- duck-typed accessors (other modules' models may be pydantic, dataclasses or dicts) ---------------


def field(obj: Any, name: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


def enum_name(value: Any) -> str:
    """'RecoveryOutcome.UNCERTAIN' / 'uncertain' / RecoveryOutcome.UNCERTAIN -> 'UNCERTAIN'."""
    if value is None:
        return ""
    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name.upper()
    return str(value).rsplit(".", 1)[-1].upper()


def as_text(value: Any, sep: str = "\n") -> str:
    """Plan rationale and similar fields may be a string or a list of strings."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        return sep.join(str(v) for v in value if v)
    return str(value)


def pretty(value: Any) -> str:
    return enum_name(value).replace("_", " ").title() if value is not None else ""


# ---- widgets ----------------------------------------------------------------------------------------


def label(text: str = "", obj_name: str | None = None, wrap: bool = True, selectable: bool = False) -> QLabel:
    """A QLabel that renders its text literally.

    Labels show file names, finding titles, plan text and AI output, all attacker-influenced. With Qt's
    default ``AutoText`` a string such as ``<a href=...>`` or ``<h1>`` would be rendered as rich text
    (UI spoofing), so every label is plain text. Nothing in the UI uses intentional rich text.
    """
    lab = QLabel()
    lab.setTextFormat(Qt.TextFormat.PlainText)
    lab.setText(text)
    if obj_name:
        lab.setObjectName(obj_name)
    lab.setWordWrap(wrap)
    if selectable:
        lab.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    return lab


class Card(QFrame):
    def __init__(self, tone: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("card")
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(16, 14, 16, 14)
        self.body.setSpacing(8)
        self.set_tone(tone)

    def set_tone(self, tone: str) -> None:
        self.setProperty("tone", tone)
        self.style().unpolish(self)
        self.style().polish(self)


def make_table(headers: list[str]) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setAlternatingRowColors(True)
    table.verticalHeader().setVisible(False)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    table.horizontalHeader().setStretchLastSection(True)
    return table


def set_rows(table: QTableWidget, rows: list[list[Any]], payloads: list[Any] | None = None) -> None:
    from PySide6.QtCore import Qt

    table.setSortingEnabled(False)
    table.setRowCount(len(rows))
    for r, row in enumerate(rows):
        for c, value in enumerate(row):
            item = QTableWidgetItem("" if value is None else str(value))
            if c == 0 and payloads is not None:
                item.setData(Qt.ItemDataRole.UserRole, payloads[r])
            table.setItem(r, c, item)
    table.resizeColumnsToContents()


def selected_payload(table: QTableWidget) -> Any:
    from PySide6.QtCore import Qt

    row = table.currentRow()
    if row < 0:
        return None
    item = table.item(row, 0)
    return item.data(Qt.ItemDataRole.UserRole) if item else None


def page_header(title: str, subtitle: str) -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 6)
    lay.setSpacing(2)
    lay.addWidget(label(title, "h1"))
    lay.addWidget(label(subtitle, "muted"))
    return w
