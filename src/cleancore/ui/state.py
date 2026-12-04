"""Application state shared by all pages (current service, latest report) with Qt signals."""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, Signal

from cleancore.core.config import Settings
from cleancore.ui.common import ProgressFn, Task

log = logging.getLogger(__name__)


def _default_factory(settings: Settings) -> Any:
    from cleancore.core.orchestrator import CleanCoreService

    return CleanCoreService(settings)


class AppState(QObject):
    service_changed = Signal()
    """Emitted after the service was (re)built; ``service`` may be None and ``service_error`` set."""
    report_changed = Signal()
    """A new CleanReport is available in ``latest_report``."""
    data_changed = Signal()
    """Scan history / quarantine content changed (after a scan, restore or delete)."""
    navigate = Signal(str)
    """Request the main window to show a page by key."""
    busy_changed = Signal(bool)
    settings_changed = Signal()
    """Settings were changed outside the Settings page (e.g. output folder on the scan page)."""

    def __init__(
        self,
        settings: Settings | None = None,
        service_factory: Callable[[Settings], Any] | None = None,
    ) -> None:
        super().__init__()
        self.settings = settings or Settings.load()
        self._factory = service_factory or _default_factory
        self.service: Any = None
        self.service_error: str | None = None
        self.latest_report: Any = None
        self.latest_path: str | None = None
        self._tasks: set[Task] = set()
        self._busy = 0
        self.rebuild_service()

    # ---- service ------------------------------------------------------------------------------------
    def rebuild_service(self) -> None:
        try:
            self.service = self._factory(self.settings)
            self.service_error = None
        except Exception as exc:  # shown to the user; the app keeps running
            log.exception("could not construct CleanCoreService")
            self.service = None
            self.service_error = f"{type(exc).__name__}: {exc}"
        self.service_changed.emit()

    def apply_settings(self, settings: Settings) -> None:
        settings.save()
        self.settings = settings
        self.rebuild_service()

    # ---- report -------------------------------------------------------------------------------------
    def set_report(self, report: Any, path: str | None) -> None:
        self.latest_report = report
        self.latest_path = path
        self.report_changed.emit()
        self.data_changed.emit()

    # ---- background work ----------------------------------------------------------------------------
    @property
    def busy(self) -> bool:
        return self._busy > 0

    def run_task(
        self,
        fn: Callable[[ProgressFn], Any],
        on_success: Callable[[Any], None],
        on_error: Callable[[str], None],
        on_progress: Callable[[str, int], None] | None = None,
        exclusive: bool = False,
    ) -> Task:
        task = Task(fn)
        if on_progress:
            task.progress.connect(on_progress)
        task.succeeded.connect(on_success)
        task.failed.connect(on_error)
        if exclusive:
            self._busy += 1
            self.busy_changed.emit(True)

        def _done() -> None:
            self._tasks.discard(task)
            if exclusive:
                self._busy -= 1
                self.busy_changed.emit(self.busy)
            task.deleteLater()

        task.finished.connect(_done)
        self._tasks.add(task)
        task.start()
        return task

    def wait_all(self, msecs: int = 5000) -> None:
        for task in list(self._tasks):
            task.wait(msecs)
