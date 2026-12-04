"""Quarantine: preserved originals. Restore to a chosen location or delete, both with confirmation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from PySide6.QtWidgets import QFileDialog, QHBoxLayout, QPushButton, QVBoxLayout, QWidget

from cleancore.ui import common
from cleancore.ui.common import field, label, make_table, page_header, selected_payload, set_rows
from cleancore.ui.state import AppState


class QuarantinePage(QWidget):
    def __init__(self, state: AppState) -> None:
        super().__init__()
        self.setObjectName("page")
        self.state = state
        root = QVBoxLayout(self)
        root.setContentsMargins(28, 24, 28, 24)
        root.setSpacing(12)
        root.addWidget(
            page_header(
                "Quarantine",
                "Every original is preserved here, unmodified and stored inert. Restoring writes the ORIGINAL "
                "(possibly malicious) file back to disk.",
            )
        )
        self.table = make_table(["Original name", "SHA-256", "Size", "Stored", "Reason", "ID"])
        self.table.itemSelectionChanged.connect(self._sync_buttons)
        root.addWidget(self.table, 1)
        self.status = label("", "muted")
        root.addWidget(self.status)
        row = QHBoxLayout()
        self.refresh_btn = QPushButton("Refresh")
        self.refresh_btn.clicked.connect(self.refresh)
        self.restore_btn = QPushButton("Restore to…")
        self.restore_btn.clicked.connect(self.restore_selected)
        self.delete_btn = QPushButton("Delete permanently")
        self.delete_btn.setObjectName("danger")
        self.delete_btn.clicked.connect(self.delete_selected)
        row.addWidget(self.refresh_btn)
        row.addStretch(1)
        row.addWidget(self.restore_btn)
        row.addWidget(self.delete_btn)
        root.addLayout(row)
        state.data_changed.connect(self.refresh)
        state.service_changed.connect(self.refresh)
        self.refresh()

    def _sync_buttons(self) -> None:
        has = selected_payload(self.table) is not None
        self.restore_btn.setEnabled(has)
        self.delete_btn.setEnabled(has)

    def refresh(self) -> None:
        service = self.state.service
        items: list[Any] = []
        if service is None:
            self.status.setText("Service unavailable.")
        else:
            try:
                items = list(service.quarantine.list())
                self.status.setText(f"{len(items)} item(s) in quarantine.")
            except Exception as exc:  # noqa: BLE001 - shown to the user
                self.status.setText(f"Could not read quarantine: {exc}")
        rows = [
            [
                field(i, "original_name"),
                field(i, "sha256"),
                f"{int(field(i, 'size', 0) or 0):,}",
                str(field(i, "stored_at", "") or "")[:19].replace("T", " "),
                field(i, "reason"),
                field(i, "id"),
            ]
            for i in items
        ]
        set_rows(self.table, rows, payloads=items)
        self._sync_buttons()

    def restore_selected(self) -> None:
        item = selected_payload(self.table)
        if item is None:
            return
        folder = QFileDialog.getExistingDirectory(self, "Restore original to folder")
        if folder:
            self.restore_item(item, folder)

    def restore_item(self, item: Any, folder: str) -> None:
        name = Path(str(field(item, "original_name") or field(item, "id"))).name
        target = Path(folder) / name
        if target.exists():
            common.notify(
                self,
                "Restore",
                f"A file named '{name}' already exists in that folder. Choose another folder.",
                error=True,
            )
            return
        if not common.confirm(
            self,
            "Restore original",
            f"Restore the ORIGINAL file '{name}' to:\n{target}\n\nThis file was quarantined because it may be "
            "malicious. Do not open it unless you are sure. Continue?",
        ):
            return
        try:
            dest = self.state.service.quarantine.restore(field(item, "id"), target)
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            common.notify(self, "Restore failed", str(exc), error=True)
            return
        common.notify(self, "Restored", f"Original restored to {dest or target}.")
        self.state.data_changed.emit()

    def delete_selected(self) -> None:
        item = selected_payload(self.table)
        if item is None:
            return
        name = field(item, "original_name")
        if not common.confirm(
            self,
            "Delete from quarantine",
            f"Permanently delete the preserved original of '{name}'?\n\nThis cannot be undone; you will no "
            "longer be able to restore it.",
        ):
            return
        try:
            self.state.service.quarantine.delete(field(item, "id"))
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            common.notify(self, "Delete failed", str(exc), error=True)
            return
        self.state.data_changed.emit()
