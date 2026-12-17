"""
VEYON OPS - Probe Engine
Independently measures ICMP ping and TCP port 11100 connectivity with bounded concurrency.
Derives deterministic four-state reachability truth table.
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session, scoped_session

from app.backends.base import BaseBackend
from app.models import Machine, ProbeResult

# Standard state labels matching Section 6.2
STATE_CONNECTED = "CONNECTED"  # UI label: "service reachable"
STATE_PORT_OPEN_PING_BLOCKED = "PORT_OPEN_PING_BLOCKED"
STATE_PING_REPLIED_PORT_CLOSED = "PING_REPLIED_PORT_CLOSED"
STATE_DISCONNECTED = "DISCONNECTED"
STATE_AUTHENTICATED = "AUTHENTICATED"


def derive_probe_state(icmp_ok: bool, tcp_ok: bool, auth_ok: bool = False) -> str:
    """Derive deterministic reachability state from independent measurements."""
    if auth_ok:
        return STATE_AUTHENTICATED
    if icmp_ok and tcp_ok:
        return STATE_CONNECTED
    if not icmp_ok and tcp_ok:
        return STATE_PORT_OPEN_PING_BLOCKED
    if icmp_ok and not tcp_ok:
        return STATE_PING_REPLIED_PORT_CLOSED
    return STATE_DISCONNECTED


class ProbeEngine:
    """Bounded-concurrency network probe manager."""

    def __init__(self, backend: BaseBackend, max_workers: int = 10, default_timeout_ms: int = 1000) -> None:
        self.backend = backend
        self.max_workers = max_workers
        self.default_timeout_ms = default_timeout_ms

    def probe_host(
        self, host: str, port: int = 11100, timeout_ms: int | None = None
    ) -> dict[str, Any]:
        """Perform independent ICMP and TCP probes against a host."""
        t_ms = timeout_ms or self.default_timeout_ms

        icmp_ok, icmp_lat = self.backend.probe_icmp(host, timeout_ms=t_ms)
        tcp_ok, tcp_lat = self.backend.probe_tcp(host, port=port, timeout_ms=t_ms)

        # Overall latency: average of successful measurements or tcp latency
        latencies = [lat for ok, lat in [(icmp_ok, icmp_lat), (tcp_ok, tcp_lat)] if ok and lat > 0]
        avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0

        state = derive_probe_state(icmp_ok, tcp_ok, auth_ok=False)

        return {
            "host": host,
            "port": port,
            "icmp_ok": icmp_ok,
            "tcp_ok": tcp_ok,
            "auth_ok": False,
            "latency_ms": avg_latency,
            "state": state,
            "timestamp": datetime.now(UTC).isoformat(),
        }

    def probe_machine(self, session: Session | scoped_session[Any], machine: Machine) -> ProbeResult:
        """Probe a specific database machine record and save measurement to DB."""
        target_ip = machine.last_ip or machine.hostname
        probe_data = self.probe_host(target_ip)

        now_utc = datetime.now(UTC)
        record = ProbeResult(
            machine_id=machine.id,
            ts=now_utc,
            icmp_ok=probe_data["icmp_ok"],
            tcp_ok=probe_data["tcp_ok"],
            auth_ok=probe_data["auth_ok"],
            latency_ms=probe_data["latency_ms"],
            state=probe_data["state"],
        )

        session.add(record)
        session.commit()
        return record

    def probe_fleet(
        self, session: Session | scoped_session[Any], group_id: int | None = None
    ) -> list[dict[str, Any]]:
        """Probe all machines in fleet or within a specific group concurrently."""
        query = select(Machine)
        if group_id is not None:
            query = query.where(Machine.group_id == group_id)

        machines = session.execute(query).scalars().all()
        if not machines:
            return []

        results: list[dict[str, Any]] = []

        with ThreadPoolExecutor(max_workers=min(self.max_workers, len(machines))) as executor:
            future_to_machine = {
                executor.submit(self.probe_host, m.last_ip or m.hostname): m
                for m in machines
            }

            now_utc = datetime.now(UTC)
            for future in as_completed(future_to_machine):
                machine = future_to_machine[future]
                try:
                    data = future.result()
                    rec = ProbeResult(
                        machine_id=machine.id,
                        ts=now_utc,
                        icmp_ok=data["icmp_ok"],
                        tcp_ok=data["tcp_ok"],
                        auth_ok=data["auth_ok"],
                        latency_ms=data["latency_ms"],
                        state=data["state"],
                    )
                    session.add(rec)
                    results.append({"machine_id": machine.id, "hostname": machine.hostname, **data})
                except Exception as err:
                    # Record disconnected state on probe exception
                    rec = ProbeResult(
                        machine_id=machine.id,
                        ts=now_utc,
                        icmp_ok=False,
                        tcp_ok=False,
                        auth_ok=False,
                        latency_ms=0.0,
                        state=STATE_DISCONNECTED,
                    )
                    session.add(rec)
                    results.append({
                        "machine_id": machine.id,
                        "hostname": machine.hostname,
                        "state": STATE_DISCONNECTED,
                        "error": str(err),
                    })

        session.commit()
        return results

    @staticmethod
    def prune_old_probes(session: Session | scoped_session[Any], retention_days: int = 30) -> int:
        """Prune historical probe records older than retention period."""
        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        stmt = delete(ProbeResult).where(ProbeResult.ts < cutoff)
        res = session.execute(stmt)
        session.commit()
        count = getattr(res, "rowcount", 0)
        return int(count or 0)
