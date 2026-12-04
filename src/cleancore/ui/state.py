"""Application state shared by all pages (current service, latest report) with Qt signals."""

from __future__ import annotations

import contextlib
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, QTimer, Signal

from cleancore.core.config import Settings
from cleancore.ui.common import ProgressFn, Task

log = logging.getLogger(__name__)

LOADING_MESSAGE = "Loading analysis engines…"


def _default_factory(settings: Settings) -> Any:
    from cleancore.core.orchestrator import CleanCoreService

    return CleanCoreService(settings)


def _warm_up(service: Any) -> None:
    """Probe engine availability once (fills the analyzer's per-session status cache).

    Runs on the service-loading thread so the first dashboard refresh / scan never pays for native module
    loading, YARA rule compilation or PATH searches on the GUI thread. A failed probe never fails the service.
    """
    statuses = getattr(getattr(service, "analyzer", None), "engine_statuses", None)
    if not callable(statuses):
        return
    try:
        statuses()
    except Exception:  # availability problems are shown per engine later
        log.exception("engine availability check failed")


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
    loading_changed = Signal(bool)
    """The service is being built in the background (True) or that build finished (False)."""
    _service_built = Signal(int, object)
    """Internal: (generation, (service, error)) from the loader thread, delivered queued to the GUI thread."""

    def __init__(
        self,
        settings: Settings | None = None,
        service_factory: Callable[[Settings], Any] | None = None,
        background: bool = False,
    ) -> None:
        """``background=True`` builds the service (and probes the engines) on a worker thread, so the
        window can be shown immediately; ``service`` stays None and ``loading`` True until it is ready
        (the build starts when the Qt event loop first runs).
        The default builds synchronously (used by tests and non-GUI callers)."""
        super().__init__()
        self.settings = settings or Settings.load()
        self._factory = service_factory or _default_factory
        self.service: Any = None
        self.service_error: str | None = None
        self.latest_report: Any = None
        self.latest_path: str | None = None
        self._tasks: set[Task] = set()
        self._busy = 0
        self._generation = 0
        self._loader: threading.Thread | None = None
        self.loading = False
        self._service_built.connect(self._on_service_built)
        if background:
            # Start the build once the event loop runs, i.e. after the window is shown, so the worker does
            # not compete for the GIL with widget construction.
            self._set_loading(True)
            scheduled = self._generation
            QTimer.singleShot(0, lambda: scheduled == self._generation and self.rebuild_service_async())
        else:
            self.rebuild_service()

    # ---- service ------------------------------------------------------------------------------------
    def rebuild_service(self) -> None:
        self._generation += 1  # supersedes any background build still in flight
        self._set_loading(False)
        try:
            self.service = self._factory(self.settings)
            self.service_error = None
        except Exception as exc:  # shown to the user; the app keeps running
            log.exception("could not construct CleanCoreService")
            self.service = None
            self.service_error = f"{type(exc).__name__}: {exc}"
        self.service_changed.emit()

    def rebuild_service_async(self) -> threading.Thread:
        """Build the service and probe the engines off the GUI thread; ``service_changed`` fires when done.

        Uses a daemon Python thread rather than a QThread: a slow first load (antivirus scanning native
        modules can take a minute) must neither delay closing the window nor abort the process with
        "QThread destroyed while running" when the user quits before the engines are ready.
        """
        self._generation += 1
        generation = self._generation
        factory, settings = self._factory, self.settings
        self.service = None
        self.service_error = None
        self._set_loading(True)
        self.service_changed.emit()

        def build() -> None:
            t0 = time.perf_counter()
            try:
                service = factory(settings)
                t1 = time.perf_counter()
                _warm_up(service)
                log.info(
                    "service ready: construct %.2fs, engine probe %.2fs", t1 - t0, time.perf_counter() - t1
                )
            except Exception as exc:  # shown to the user; the app keeps running
                log.exception("could not construct CleanCoreService")
                result: tuple[Any, str | None] = (None, f"{type(exc).__name__}: {exc}")
            else:
                result = (service, None)
            with contextlib.suppress(RuntimeError):  # the window (and this QObject) may already be gone
                self._service_built.emit(generation, result)  # queued to the GUI thread

        thread = threading.Thread(target=build, name="cleancore-service-loader", daemon=True)
        self._loader = thread
        thread.start()
        return thread

    def _on_service_built(self, generation: int, result: tuple[Any, str | None]) -> None:
        if generation != self._generation:
            return  # settings changed meanwhile; a newer build owns the state
        self.service, self.service_error = result
        self._set_loading(False)
        self.service_changed.emit()

    def wait_loading(self, timeout: float | None = None) -> bool:
        """Block until a background service build has finished (tests / CLI); True if none is running."""
        if self._loader is not None:
            self._loader.join(timeout)
            return not self._loader.is_alive()
        return True

    def _set_loading(self, value: bool) -> None:
        if self.loading != value:
            self.loading = value
            self.loading_changed.emit(value)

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
