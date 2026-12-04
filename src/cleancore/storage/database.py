"""SQLite persistence (SQLAlchemy 2.0 ORM): scan history, quarantine items and known-good baselines.

Every public method opens its own short-lived session, so a single ``Database`` instance can be shared
between the UI thread and scan worker threads. Returned ORM objects are detached with all columns loaded.
"""

from __future__ import annotations

import json
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Boolean, DateTime, Integer, String, Text, create_engine, event, func, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


def _now() -> datetime:
    return datetime.now(UTC)


def _new_id() -> str:
    return uuid.uuid4().hex


class Base(DeclarativeBase):
    pass


class ScanRecord(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=_new_id)
    time: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    path: Mapped[str] = mapped_column(Text)
    name: Mapped[str] = mapped_column(String(512))
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    file_type: Mapped[str] = mapped_column(String(32), default="")
    verdict: Mapped[str] = mapped_column(String(32))
    score: Mapped[int] = mapped_column(Integer, default=0)
    findings_json: Mapped[str] = mapped_column(Text, default="[]")
    plan_outcome: Mapped[str | None] = mapped_column(String(32), nullable=True)
    strategy: Mapped[str | None] = mapped_column(String(64), nullable=True)
    plan_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    recovery_success: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    recovery_verified: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    recovery_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    output_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    output_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    quarantine_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    report_json_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    report_html_path: Mapped[str | None] = mapped_column(Text, nullable=True)

    @property
    def findings(self) -> list[dict[str, Any]]:
        try:
            return list(json.loads(self.findings_json or "[]"))
        except ValueError:
            return []


class QuarantineRecord(Base):
    __tablename__ = "quarantine_items"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    stored_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    original_name: Mapped[str] = mapped_column(String(512))
    original_path: Mapped[str] = mapped_column(Text)
    size: Mapped[int] = mapped_column(Integer)
    reason: Mapped[str] = mapped_column(String(256), default="")
    blob_path: Mapped[str] = mapped_column(Text)


class BaselineRecord(Base):
    __tablename__ = "baselines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    registered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now, index=True)
    name: Mapped[str] = mapped_column(String(512))
    name_key: Mapped[str] = mapped_column(String(512), index=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    size: Mapped[int] = mapped_column(Integer)
    source_path: Mapped[str] = mapped_column(Text, default="")
    version_info_json: Mapped[str] = mapped_column(Text, default="{}")
    note: Mapped[str] = mapped_column(Text, default="")

    @property
    def version_info(self) -> dict[str, str]:
        try:
            return dict(json.loads(self.version_info_json or "{}"))
        except ValueError:
            return {}


def _dump(obj: Any) -> str | None:
    if obj is None:
        return None
    if hasattr(obj, "model_dump_json"):
        return str(obj.model_dump_json())
    return json.dumps(obj, default=str)


class Database:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.engine = create_engine(
            f"sqlite:///{self.path.as_posix()}",
            connect_args={"check_same_thread": False, "timeout": 30},
            future=True,
        )

        @event.listens_for(self.engine, "connect")
        def _pragmas(dbapi_conn: Any, _rec: Any) -> None:  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        Base.metadata.create_all(self.engine)
        self._session = sessionmaker(self.engine, expire_on_commit=False)
        self._write_lock = threading.RLock()

    def close(self) -> None:
        self.engine.dispose()

    # ------------------------------------------------------------------ scans
    def record_scan(self, result: Any, plan: Any = None, recovery: Any = None, quarantine_id: str | None = None,
                    report_json: str | None = None, report_html: str | None = None) -> str:
        ident = result.identity
        findings = [json.loads(f.model_dump_json()) for f in result.findings]
        rec = ScanRecord(
            id=_new_id(),
            path=str(ident.path),
            name=str(ident.name),
            sha256=str(ident.sha256),
            file_type=str(getattr(ident, "file_type", "")),
            verdict=str(result.verdict),
            score=int(result.score),
            findings_json=json.dumps(findings, default=str),
            plan_outcome=str(plan.outcome) if plan is not None else None,
            strategy=getattr(plan, "strategy", None),
            plan_json=_dump(plan),
            recovery_success=bool(recovery.success) if recovery is not None else None,
            recovery_verified=bool(getattr(recovery, "verified", False)) if recovery is not None else None,
            recovery_json=_dump(recovery),
            output_path=str(recovery.output_path) if recovery is not None and recovery.output_path else None,
            output_sha256=getattr(recovery, "output_sha256", None) if recovery is not None else None,
            quarantine_id=quarantine_id,
            report_json_path=report_json,
            report_html_path=report_html,
        )
        with self._write_lock, self._session.begin() as s:
            s.add(rec)
        return rec.id

    def update_scan_reports(self, scan_id: str, report_json: str | None, report_html: str | None) -> None:
        with self._write_lock, self._session.begin() as s:
            rec = s.get(ScanRecord, scan_id)
            if rec is not None:
                rec.report_json_path, rec.report_html_path = report_json, report_html

    def list_scans(self, limit: int = 100) -> list[ScanRecord]:
        with self._session() as s:
            return list(s.scalars(select(ScanRecord).order_by(ScanRecord.time.desc()).limit(max(1, limit))))

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        with self._session() as s:
            return s.get(ScanRecord, scan_id)

    def count_scans(self) -> int:
        with self._session() as s:
            return int(s.scalar(select(func.count()).select_from(ScanRecord)) or 0)

    # ------------------------------------------------------------------ quarantine
    def add_quarantine_item(self, *, id: str, sha256: str, original_name: str, original_path: str, size: int,
                            reason: str, blob_path: str, stored_at: datetime | None = None) -> QuarantineRecord:
        rec = QuarantineRecord(id=id, sha256=sha256, original_name=original_name, original_path=original_path,
                               size=size, reason=reason[:256], blob_path=blob_path, stored_at=stored_at or _now())
        with self._write_lock, self._session.begin() as s:
            s.add(rec)
        return rec

    def list_quarantine(self) -> list[QuarantineRecord]:
        with self._session() as s:
            return list(s.scalars(select(QuarantineRecord).order_by(QuarantineRecord.stored_at.desc())))

    def get_quarantine_item(self, item_id: str) -> QuarantineRecord | None:
        with self._session() as s:
            return s.get(QuarantineRecord, item_id)

    def remove_quarantine_item(self, item_id: str) -> bool:
        with self._write_lock, self._session.begin() as s:
            rec = s.get(QuarantineRecord, item_id)
            if rec is None:
                return False
            s.delete(rec)
            return True

    # ------------------------------------------------------------------ baselines
    def add_baseline(self, *, name: str, sha256: str, size: int, source_path: str = "",
                     version_info: dict[str, str] | None = None, note: str = "") -> BaselineRecord:
        with self._write_lock, self._session.begin() as s:
            existing = s.scalars(select(BaselineRecord).where(
                BaselineRecord.name_key == name.lower(), BaselineRecord.sha256 == sha256)).first()
            if existing is not None:
                return existing
            rec = BaselineRecord(name=name, name_key=name.lower(), sha256=sha256, size=size,
                                 source_path=source_path, version_info_json=json.dumps(version_info or {}),
                                 note=note)
            s.add(rec)
        return rec

    def find_baselines(self, name: str) -> list[BaselineRecord]:
        with self._session() as s:
            q = select(BaselineRecord).where(BaselineRecord.name_key == name.lower()).order_by(
                BaselineRecord.registered_at.desc(), BaselineRecord.id.desc())
            return list(s.scalars(q))

    def list_baselines(self) -> list[BaselineRecord]:
        with self._session() as s:
            return list(s.scalars(select(BaselineRecord).order_by(BaselineRecord.registered_at.desc())))

    def remove_baseline(self, baseline_id: int) -> bool:
        with self._write_lock, self._session.begin() as s:
            rec = s.get(BaselineRecord, baseline_id)
            if rec is None:
                return False
            s.delete(rec)
            return True
