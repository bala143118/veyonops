"""
VEYON OPS - Tamper-Evident Audit Log Engine
Implements SHA256 cryptographic hash-chaining over canonical JSON records.
Enforces Rule 4 (Never log secrets) and Rule 5 (No claim without evidence).
"""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, scoped_session

from app.models import AuditLog

GENESIS_HASH = "0" * 64


def format_timestamp(dt: datetime) -> str:
    """Ensure deterministic ISO timestamp representation across all database backends."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonical_json(data: dict[str, Any]) -> str:
    """Serialize dictionary to canonical JSON representation:
    - Keys sorted lexicographically
    - No extraneous whitespace
    - UTF-8 compatible
    """
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(prev_hash: str, payload_dict: dict[str, Any]) -> str:
    """Compute SHA256(prev_hash || canonical_json(entry))."""
    canonical_repr = canonical_json(payload_dict)
    hasher = hashlib.sha256()
    hasher.update(prev_hash.encode("utf-8"))
    hasher.update(canonical_repr.encode("utf-8"))
    return hasher.hexdigest()


class AuditEngine:
    """Manager for recording and verifying cryptographically chained audit events."""

    @staticmethod
    def sanitize_params(params: dict[str, Any] | None) -> dict[str, Any]:
        """Scrub any sensitive keywords (password, token, secret, key material)
        before storing or hashing.
        """
        if not params:
            return {}

        sanitized: dict[str, Any] = {}
        sensitive_keys = {"password", "pw", "token", "secret", "private_key", "secret_key"}

        for k, v in params.items():
            k_lower = str(k).lower()
            if any(s in k_lower for s in sensitive_keys):
                sanitized[k] = "[REDACTED]"
            elif isinstance(v, str) and "PRIVATE KEY" in v:
                sanitized[k] = "[REDACTED_KEY_MATERIAL]"
            elif isinstance(v, dict):
                sanitized[k] = AuditEngine.sanitize_params(v)
            else:
                sanitized[k] = v

        return sanitized

    @classmethod
    def record_event(
        cls,
        session: Session | scoped_session[Any],
        actor: str,
        action: str,
        target: str,
        params: dict[str, Any] | None = None,
        result: str = "success",
    ) -> AuditLog:
        """Append an event to the audit trail with next cryptographic hash."""
        clean_params = cls.sanitize_params(params)
        params_str = canonical_json(clean_params)

        # Get latest entry to determine previous hash
        latest_entry = session.execute(
            select(AuditLog).order_by(AuditLog.id.desc()).limit(1)
        ).scalar_one_or_none()

        prev_hash = latest_entry.entry_hash if latest_entry else GENESIS_HASH

        now_utc = datetime.now(UTC)
        payload_to_hash = {
            "ts": format_timestamp(now_utc),
            "actor": actor,
            "action": action,
            "target": target,
            "params_json": params_str,
            "result": result,
        }

        entry_hash = compute_entry_hash(prev_hash, payload_to_hash)

        entry = AuditLog(
            ts=now_utc,
            actor=actor,
            action=action,
            target=target,
            params_json=params_str,
            result=result,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

        session.add(entry)
        session.commit()
        return entry

    @staticmethod
    def verify_chain(session: Session | scoped_session[Any]) -> tuple[bool, str, int]:
        """Verify complete cryptographic integrity of the audit chain from genesis.
        Returns: (is_valid, detail_message, count_of_records_verified).
        """
        entries = session.execute(
            select(AuditLog).order_by(AuditLog.id.asc())
        ).scalars().all()

        if not entries:
            return True, "Audit log is empty; genesis valid.", 0

        expected_prev_hash = GENESIS_HASH

        for idx, entry in enumerate(entries):
            # 1. Verify prev_hash matches previous record
            if entry.prev_hash != expected_prev_hash:
                return (
                    False,
                    f"Chain break at record ID {entry.id} (index {idx}): "
                    f"prev_hash {entry.prev_hash} does not match expected {expected_prev_hash}.",
                    idx,
                )

            # 2. Recalculate entry_hash over exact recorded fields
            payload_to_hash = {
                "ts": format_timestamp(entry.ts),
                "actor": entry.actor,
                "action": entry.action,
                "target": entry.target,
                "params_json": entry.params_json,
                "result": entry.result,
            }
            computed = compute_entry_hash(entry.prev_hash, payload_to_hash)

            if computed != entry.entry_hash:
                return (
                    False,
                    f"Tamper detected at record ID {entry.id}: "
                    f"computed hash {computed} does not match stored hash {entry.entry_hash}.",
                    idx,
                )

            expected_prev_hash = entry.entry_hash

        return True, f"Audit chain verified successfully ({len(entries)} entries intact).", len(entries)
