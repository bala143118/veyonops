"""
Unit tests for VEYON OPS Backend Adapters (Base, Fake, Windows).
Verifies contract adherence, security invariants, and simulation boundaries.
"""

import pytest

from app.backends.fake import FakeBackend, SecurityError
from app.backends.windows import WindowsBackend


def test_fake_backend_simulation_flag() -> None:
    backend = FakeBackend()
    assert backend.is_simulation is True


def test_windows_backend_simulation_flag() -> None:
    backend = WindowsBackend()
    assert backend.is_simulation is False


def test_fake_backend_service_lifecycle() -> None:
    backend = FakeBackend()
    # Initial status
    status = backend.get_service_status("VeyonService")
    assert status["status"] == "running"
    assert status["exists"] is True

    # Stop service
    res = backend.ensure_service("VeyonService", state="stopped")
    assert res["success"] is True
    assert res["changed"] is True
    assert res["service"]["status"] == "stopped"

    # Idempotent call - running again should report changed=False
    res2 = backend.ensure_service("VeyonService", state="stopped")
    assert res2["success"] is True
    assert res2["changed"] is False

    # Restart
    restart_res = backend.restart_service("VeyonService")
    assert restart_res["success"] is True
    assert restart_res["service"]["status"] == "running"


def test_firewall_rule_rejects_unscoped_subnet() -> None:
    backend = FakeBackend()
    with pytest.raises(ValueError, match="never 'Any'"):
        backend.ensure_firewall_rule(subnet="Any")

    with pytest.raises(ValueError, match="never 'Any'"):
        backend.ensure_firewall_rule(subnet="0.0.0.0/0")

    # Scoped subnet succeeds
    res = backend.ensure_firewall_rule(subnet="192.168.1.0/24")
    assert res["success"] is True
    assert res["rule"]["subnet"] == "192.168.1.0/24"


def test_sas_policy_idempotency() -> None:
    backend = FakeBackend()
    res1 = backend.ensure_sas_policy(1)
    assert res1["success"] is True
    assert res1["changed"] is False  # Already default 1

    res2 = backend.ensure_sas_policy(3)
    assert res2["success"] is True
    assert res2["changed"] is True
    assert res2["sas_policy"] == 3


def test_keypair_name_validation() -> None:
    backend = FakeBackend()
    with pytest.raises(ValueError, match="letters"):
        backend.create_keypair("teacher-123")

    with pytest.raises(ValueError, match="letters"):
        backend.create_keypair("admin; rm -rf")

    res = backend.create_keypair("exam")
    assert res["success"] is True
    assert "public_fingerprint" in res


def test_security_invariant_private_key_purging() -> None:
    backend = FakeBackend()
    # Initial state has teacher private key
    privates = backend.find_private_keys()
    assert len(privates) > 0
    assert any(k["name"] == "teacher" for k in privates)

    # Purge private keys (essential for slave nodes)
    purge_res = backend.purge_private_keys("teacher")
    assert purge_res["success"] is True
    assert "teacher" in purge_res["purged_keys"]

    # Verify no private keys remain
    assert len(backend.find_private_keys()) == 0


def test_push_to_host_rejects_private_key_material() -> None:
    backend = FakeBackend()
    private_key_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA..."
    with pytest.raises(SecurityError, match="CRITICAL VIOLATION"):
        backend.push_to_host("192.168.1.50", private_key_pem)

    public_key_pem = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A..."
    push_res = backend.push_to_host("192.168.1.50", public_key_pem)
    assert push_res["success"] is True
    assert push_res["invariant_verified"] is True


def test_probe_truth_table() -> None:
    backend = FakeBackend()
    # Configure 4 distinct test hosts matching probe state truth table
    backend.set_host_state("10.0.0.1", icmp=True, tcp=True, latency=3.2)
    backend.set_host_state("10.0.0.2", icmp=False, tcp=True, latency=5.1)
    backend.set_host_state("10.0.0.3", icmp=True, tcp=False, latency=2.0)
    backend.set_host_state("10.0.0.4", icmp=False, tcp=False, latency=0.0)

    # 1. ICMP=True, TCP=True -> Connected (Service reachable)
    icmp1, lat1 = backend.probe_icmp("10.0.0.1")
    tcp1, _ = backend.probe_tcp("10.0.0.1")
    assert icmp1 is True and tcp1 is True
    assert lat1 == 3.2

    # 2. ICMP=False, TCP=True -> Port open, ping blocked
    icmp2, _ = backend.probe_icmp("10.0.0.2")
    tcp2, _ = backend.probe_tcp("10.0.0.2")
    assert icmp2 is False and tcp2 is True

    # 3. ICMP=True, TCP=False -> Ping replied, port closed
    icmp3, _ = backend.probe_icmp("10.0.0.3")
    tcp3, _ = backend.probe_tcp("10.0.0.3")
    assert icmp3 is True and tcp3 is False

    # 4. ICMP=False, TCP=False -> Disconnected
    icmp4, _ = backend.probe_icmp("10.0.0.4")
    tcp4, _ = backend.probe_tcp("10.0.0.4")
    assert icmp4 is False and tcp4 is False
