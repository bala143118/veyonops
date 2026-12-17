"""
VEYON OPS - Database Models (SQLAlchemy 2.0)
Implements Section 6.11 Data Model with SQLite WAL mode and tamper-evident audit logging.
"""

import contextlib
import json
from datetime import UTC, datetime
from typing import Any, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    event,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    mapped_column,
    relationship,
    scoped_session,
    sessionmaker,
)


class Base(DeclarativeBase):
    """Declarative base class for SQLAlchemy 2.0 ORM models."""


class Machine(Base):
    """Monitored client or master computer in fleet."""

    __tablename__ = "machines"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    mac: Mapped[str] = mapped_column(String(17), nullable=False, unique=True, index=True)
    last_ip: Mapped[str] = mapped_column(String(45), nullable=False)
    role: Mapped[str] = mapped_column(String(16), default="Slave", nullable=False)  # 'Master' or 'Slave'
    group_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("groups.id"), nullable=True)
    veyon_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    added_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(UTC), nullable=False
    )

    group: Mapped[Optional["Group"]] = relationship("Group", back_populates="machines")
    probe_results: Mapped[list["ProbeResult"]] = relationship(
        "ProbeResult", back_populates="machine", cascade="all, delete-orphan"
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "hostname": self.hostname,
            "mac": self.mac,
            "last_ip": self.last_ip,
            "role": self.role,
            "group_id": self.group_id,
            "group_name": self.group.name if self.group else None,
            "veyon_version": self.veyon_version,
            "added_at": self.added_at.isoformat() if self.added_at else None,
        }


class Group(Base):
    """Classroom or laboratory grouping of machines."""

    __tablename__ = "groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)

    machines: Mapped[list["Machine"]] = relationship("Machine", back_populates="group")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "machine_count": len(self.machines) if self.machines else 0,
        }


class ProbeResult(Base):
    """Historical ping/port measurement for fleet machines."""

    __tablename__ = "probe_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    machine_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("machines.id", ondelete="CASCADE"), nullable=False
    )
    ts: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(UTC), nullable=False
    )
    icmp_ok: Mapped[bool] = mapped_column(Boolean, nullable=False)
    tcp_ok: Mapped[bool] = mapped_column(Boolean, nullable=False)
    auth_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)

    machine: Mapped["Machine"] = relationship("Machine", back_populates="probe_results")

    __table_args__ = (
        Index("ix_probe_results_machine_ts", "machine_id", "ts"),
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "machine_id": self.machine_id,
            "ts": self.ts.isoformat() if self.ts else None,
            "icmp_ok": self.icmp_ok,
            "tcp_ok": self.tcp_ok,
            "auth_ok": self.auth_ok,
            "latency_ms": self.latency_ms,
            "state": self.state,
        }


class AuditLog(Base):
    """Tamper-evident cryptographically chained audit log (Section 6.4)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(UTC), nullable=False, index=True
    )
    actor: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    params_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    result: Mapped[str] = mapped_column(String(32), nullable=False)  # 'success', 'failure', 'rejected'
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts.isoformat() if self.ts else None,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "params_json": json.loads(self.params_json) if self.params_json else {},
            "result": self.result,
            "prev_hash": self.prev_hash,
            "entry_hash": self.entry_hash,
        }


class Snapshot(Base):
    """System state snapshots captured before mutations."""

    __tablename__ = "snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(UTC), nullable=False
    )
    machine_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("machines.id", ondelete="SET NULL"), nullable=True
    )
    kind: Mapped[str] = mapped_column(String(64), nullable=False)  # 'pre_mutation', 'manual', 'preflight'
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "ts": self.ts.isoformat() if self.ts else None,
            "machine_id": self.machine_id,
            "kind": self.kind,
            "payload_json": json.loads(self.payload_json) if self.payload_json else {},
            "created_by": self.created_by,
        }


class User(Base):
    """Operator accounts with RBAC roles ('admin' or 'teacher')."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    pw_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="teacher", nullable=False)  # 'admin' or 'teacher'
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    def __init__(self, **kwargs: Any) -> None:
        if "password_hash" in kwargs and "pw_hash" not in kwargs:
            kwargs["pw_hash"] = kwargs.pop("password_hash")
        super().__init__(**kwargs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "failed_logins": self.failed_logins,
            "locked_until": self.locked_until.isoformat() if self.locked_until else None,
        }


class KeyMetadata(Base):
    """Metadata and fingerprints of Veyon cryptographic keys (NEVER stores private keys)."""

    __tablename__ = "keys_meta"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key_name: Mapped[str] = mapped_column(String(64), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(UTC), nullable=False
    )
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "key_name": self.key_name,
            "fingerprint": self.fingerprint,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "status": self.status,
        }


# Enable SQLite WAL and foreign key constraints on all sqlite connections
@event.listens_for(Engine, "connect")
def set_sqlite_pragma(dbapi_connection: Any, connection_record: Any) -> None:
    if "sqlite" in str(type(dbapi_connection)).lower() or hasattr(dbapi_connection, "cursor"):
        with contextlib.suppress(Exception):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()


class WebsitePolicy(Base):
    """Dynamic Website Control policy and live enforcement state per machine (Additive)."""

    __tablename__ = "website_policies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    machine_id: Mapped[int] = mapped_column(Integer, ForeignKey("machines.id"), nullable=False, index=True)
    mode: Mapped[str] = mapped_column(String(32), default="MONITOR", nullable=False)  # 'MONITOR' | 'STRICT_LOCK'
    target_url: Mapped[str] = mapped_column(String(2048), nullable=False)
    allowed_domains: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    state: Mapped[str] = mapped_column(String(32), default="PENDING", nullable=False)  # PENDING, ACTIVE, LOCKED, UNLOCKED, OFFLINE, ENFORCEMENT_FAILED
    current_url: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    current_title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    browser_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_reported_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(UTC), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(UTC), onupdate=lambda: datetime.now(UTC), nullable=False
    )

    machine: Mapped["Machine"] = relationship("Machine")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "machine_id": self.machine_id,
            "mode": self.mode,
            "target_url": self.target_url,
            "allowed_domains": json.loads(self.allowed_domains) if self.allowed_domains else [],
            "state": self.state,
            "current_url": self.current_url,
            "current_title": self.current_title,
            "browser_name": self.browser_name,
            "last_reported_at": self.last_reported_at.isoformat() if self.last_reported_at else None,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }


class WebsiteNavigationLog(Base):
    """Dynamic navigation and violation audit log per machine (Additive)."""

    __tablename__ = "website_navigation_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    machine_id: Mapped[int] = mapped_column(Integer, ForeignKey("machines.id"), nullable=False, index=True)
    url: Mapped[str] = mapped_column(String(2048), nullable=False)
    title: Mapped[str | None] = mapped_column(String(512), nullable=True)
    browser: Mapped[str | None] = mapped_column(String(64), nullable=True)
    event_type: Mapped[str] = mapped_column(String(32), default="NAVIGATE", nullable=False)  # 'NAVIGATE', 'BLOCKED_VIOLATION', 'POLICY_APPLIED'
    timestamp: Mapped[datetime] = mapped_column(
        DateTime, default=lambda: datetime.now(UTC), nullable=False
    )

    machine: Mapped["Machine"] = relationship("Machine")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "machine_id": self.machine_id,
            "url": self.url,
            "title": self.title,
            "browser": self.browser,
            "event_type": self.event_type,
            "timestamp": self.timestamp.isoformat(),
        }


class Database:
    """Database session and lifecycle manager."""

    def __init__(self, engine: Engine | None = None) -> None:
        self.engine = engine
        self._session_factory: scoped_session | None = None

    def init_engine(self, engine: Engine) -> None:
        self.engine = engine
        self._session_factory = scoped_session(
            sessionmaker(autocommit=False, autoflush=False, bind=engine)
        )

    @property
    def session(self) -> scoped_session:
        if self._session_factory is None:
            raise RuntimeError("Database engine not initialized. Call init_engine() first.")
        return self._session_factory

    def create_all(self) -> None:
        if self.engine is None:
            raise RuntimeError("Database engine not initialized.")
        Base.metadata.create_all(bind=self.engine)

    def drop_all(self) -> None:
        if self.engine is None:
            raise RuntimeError("Database engine not initialized.")
        Base.metadata.drop_all(bind=self.engine)


# Global database instance
db = Database()
