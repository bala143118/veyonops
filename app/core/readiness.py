"""
VEYON OPS - Readiness Report Engine
Calculates classroom fleet readiness ("N/M ready") with per-machine diagnostic reasons.
Renders PDF via WeasyPrint with automatic fallback to high-fidelity printable HTML.
"""

from datetime import UTC, datetime
from typing import Any

from jinja2 import Template
from sqlalchemy import select
from sqlalchemy.orm import Session, scoped_session

from app.backends.base import BaseBackend
from app.core.health.registry import HealthRegistry
from app.core.probe import STATE_CONNECTED, ProbeEngine
from app.models import Group, Machine

READINESS_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>VEYON OPS - Fleet Readiness Report</title>
    <style>
        body {
            font-family: 'Courier New', Courier, monospace;
            background-color: #0b0f12;
            color: #d1d5db;
            padding: 30px;
            margin: 0;
        }
        .container { max-width: 900px; margin: auto; border: 1px solid #1f2937; padding: 25px; border-radius: 8px; }
        .header { border-bottom: 2px solid #10b981; padding-bottom: 15px; margin-bottom: 20px; }
        .title { color: #10b981; font-size: 24px; font-weight: bold; margin: 0; }
        .subtitle { color: #6b7280; font-size: 13px; margin-top: 5px; }
        .score-box {
            display: flex;
            background-color: #111827;
            padding: 20px;
            border-radius: 6px;
            margin-bottom: 25px;
            border-left: 4px solid #10b981;
        }
        .score { font-size: 36px; font-weight: bold; color: #10b981; }
        .score-label { color: #9ca3af; margin-left: 15px; font-size: 14px; align-self: center; }
        table { width: 100%; border-collapse: collapse; margin-top: 15px; font-size: 13px; }
        th { background-color: #1f2937; color: #10b981; text-align: left; padding: 10px; border: 1px solid #374151; }
        td { padding: 10px; border: 1px solid #374151; }
        tr:nth-child(even) { background-color: #0f172a; }
        .badge { padding: 3px 8px; border-radius: 4px; font-weight: bold; font-size: 11px; }
        .badge-ready { background-color: #064e3b; color: #34d399; border: 1px solid #059669; }
        .badge-notready { background-color: #7f1d1d; color: #f87171; border: 1px solid #dc2626; }
        .footer { margin-top: 30px; border-top: 1px solid #1f2937; padding-top: 10px; font-size: 11px; color: #4b5563; text-align: center; }
        @media print {
            body { background: white; color: black; padding: 0; }
            .container { border: none; }
            th { background-color: #f3f4f6; color: black; }
        }
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <h1 class="title">VEYON OPS FLEET READINESS REPORT</h1>
        <div class="subtitle">Generated: {{ report.generated_at }} | Target Group: {{ report.group_name }} | Author: Balamurugan S</div>
    </div>

    <div class="score-box">
        <div class="score">{{ report.ready_count }} / {{ report.total_machines }}</div>
        <div class="score-label">
            <strong>FLEET READINESS SCORE ({{ report.readiness_percentage }}%)</strong><br>
            {{ report.ready_count }} machines fully verified and reachable; {{ report.unready_count }} machines requiring operator remediation.
        </div>
    </div>

    <h3>Master Node Infrastructure Health</h3>
    <p>Overall System Health: <strong>{{ report.master_health.overall_status.upper() }}</strong> (Passed: {{ report.master_health.passed }}/{{ report.master_health.total_checks }})</p>

    <h3>Student Node Inventory Breakdown</h3>
    <table>
        <thead>
            <tr>
                <th>Hostname</th>
                <th>IP Address</th>
                <th>MAC Address</th>
                <th>Status</th>
                <th>Latency</th>
                <th>Diagnostic Reason</th>
            </tr>
        </thead>
        <tbody>
        {% for m in report.machines %}
            <tr>
                <td><strong>{{ m.hostname }}</strong></td>
                <td>{{ m.ip }}</td>
                <td>{{ m.mac }}</td>
                <td>
                    {% if m.is_ready %}
                    <span class="badge badge-ready">READY</span>
                    {% else %}
                    <span class="badge badge-notready">NOT READY</span>
                    {% endif %}
                </td>
                <td>{{ m.latency }} ms</td>
                <td>{{ m.reason }}</td>
            </tr>
        {% endfor %}
        </tbody>
    </table>

    <div class="footer">
        VEYON OPS Enterprise Classroom Monitoring & Security Platform &bull; Core Security Invariant Strictly Enforced &bull; Tamper-Evident Audit Logging Active
    </div>
</div>
</body>
</html>
"""


class ReadinessEngine:
    """Computes classroom readiness and compiles reports."""

    def __init__(self, backend: BaseBackend) -> None:
        self.backend = backend

    def generate_report(self, session: Session | scoped_session[Any], group_id: int | None = None) -> dict[str, Any]:
        """Produce comprehensive fleet readiness metrics."""
        query = select(Machine)
        group_name = "All Fleet Groups"
        if group_id is not None:
            query = query.where(Machine.group_id == group_id)
            g = session.get(Group, group_id)
            if g:
                group_name = g.name

        machines = session.execute(query).scalars().all()

        # Execute probe across machines
        probe_engine = ProbeEngine(backend=self.backend)
        probe_results = probe_engine.probe_fleet(session, group_id=group_id)
        probe_map = {r["machine_id"]: r for r in probe_results}

        # Master health checks
        reg = HealthRegistry()
        master_health = reg.run_all(self.backend, session=session)

        machine_rows = []
        ready_count = 0

        for m in machines:
            p_data = probe_map.get(m.id)
            state = p_data.get("state", "UNKNOWN") if p_data else "UNKNOWN"
            latency = p_data.get("latency_ms", 0.0) if p_data else 0.0

            is_ready = state == STATE_CONNECTED
            if is_ready:
                ready_count += 1
                reason = "Service reachable on port 11100, ICMP responsive."
            else:
                if state == "PORT_OPEN_PING_BLOCKED":
                    reason = "TCP 11100 open, ICMP ping blocked by host firewall."
                elif state == "PING_REPLIED_PORT_CLOSED":
                    reason = "Host online, but VeyonService is stopped or port 11100 closed."
                elif state == "DISCONNECTED":
                    reason = "Host is unreachable (offline or disconnected from network)."
                else:
                    reason = f"Unresolved state: {state}."

            machine_rows.append({
                "id": m.id,
                "hostname": m.hostname,
                "ip": m.last_ip,
                "mac": m.mac,
                "role": m.role,
                "is_ready": is_ready,
                "state": state,
                "latency": latency,
                "reason": reason,
            })

        total = len(machines)
        pct = round((ready_count / total * 100), 1) if total > 0 else 0.0

        return {
            "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "group_name": group_name,
            "group_id": group_id,
            "total_machines": total,
            "ready_count": ready_count,
            "unready_count": total - ready_count,
            "readiness_percentage": pct,
            "master_health": master_health,
            "machines": machine_rows,
        }

    def render_html(self, report_data: dict[str, Any]) -> str:
        """Render readiness report to HTML string."""
        tmpl = Template(READINESS_HTML_TEMPLATE)
        return str(tmpl.render(report=report_data))

    def render_pdf_or_html(self, report_data: dict[str, Any]) -> tuple[bytes, str, str]:
        """Compile PDF using WeasyPrint if available; otherwise return HTML with proper headers."""
        html_str = self.render_html(report_data)

        try:
            from weasyprint import HTML  # type: ignore[import-untyped]
            pdf_bytes = HTML(string=html_str).write_pdf()
            return pdf_bytes, "application/pdf", "readiness_report.pdf"
        except (ImportError, Exception):
            # Fallback to HTML as specified in Section 3 & 6.8
            return html_str.encode("utf-8"), "text/html; charset=utf-8", "readiness_report.html"
