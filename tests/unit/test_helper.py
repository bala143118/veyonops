"""
Unit tests for Privileged Helper Process (Phase 4).
Tests:
1. Token authentication and invalid token rejection.
2. Whitelist enforcement (rejecting any unapproved action).
3. Parameter validation and injection resistance.
4. All 12 whitelisted actions via HelperServer and FakeBackend.
5. Client dispatch and exception mapping.
"""

import tempfile

import pytest

from app.backends.fake import FakeBackend
from helper.client import HelperActionError, HelperAuthError, HelperClient
from helper.protocol import WHITELISTED_ACTIONS
from helper.server import HelperServer


@pytest.fixture
def fake_backend() -> FakeBackend:
    return FakeBackend()


@pytest.fixture
def helper_server(fake_backend: FakeBackend) -> HelperServer:
    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as tf:
        token_path = tf.name

    server = HelperServer(backend=fake_backend, token_file=token_path)
    return server


@pytest.fixture
def helper_client(helper_server: HelperServer) -> HelperClient:
    return HelperClient(token=helper_server.token, direct_server=helper_server)


def test_token_authentication_success(helper_client: HelperClient) -> None:
    res = helper_client.execute_action("ensure_service", {"service_name": "VeyonService", "startup_type": "auto"})
    assert res.get("success") is True


def test_invalid_token_rejected_with_auth_error(helper_server: HelperServer) -> None:
    bad_client = HelperClient(token="bad_token_12345678901234567890", direct_server=helper_server)
    with pytest.raises(HelperAuthError) as exc_info:
        bad_client.execute_action("ensure_service")
    assert "Unauthorized" in str(exc_info.value)


def test_non_whitelisted_action_rejected(helper_server: HelperServer) -> None:
    # Direct raw request test for invalid action
    raw_req = (
        f'{{"token": "{helper_server.token}", "action": "format_c_drive", "params": {{}}}}'
    )
    raw_resp = helper_server.handle_request_str(raw_req)
    assert '"success":false' in raw_resp
    assert "whitelist" in raw_resp or "validation failed" in raw_resp


def test_command_injection_in_action_parameters_rejected(helper_client: HelperClient) -> None:
    # Create keys only accepts alphabetic characters
    with pytest.raises(HelperActionError) as exc_info:
        helper_client.execute_action("create_keys", {"key_name": "teacher; calc.exe"})
    assert "validation failed" in str(exc_info.value).lower()


def test_all_twelve_whitelisted_actions(helper_client: HelperClient, fake_backend: FakeBackend) -> None:
    """Exercise each of the 12 approved helper actions end-to-end."""
    assert len(WHITELISTED_ACTIONS) == 12

    # 1. ensure_service
    res1 = helper_client.execute_action("ensure_service", {"service_name": "VeyonService", "startup_type": "auto"})
    assert res1.get("success") is True

    # 2. restart_service
    res2 = helper_client.execute_action("restart_service", {"service_name": "VeyonService"})
    assert res2.get("success") is True

    # 3. ensure_firewall
    res3 = helper_client.execute_action("ensure_firewall", {"rule_name": "Veyon-Server-11100", "subnet": "10.0.0.0/24"})
    assert res3.get("success") is True

    # 4. ensure_sas
    res4 = helper_client.execute_action("ensure_sas", {"value": 1})
    assert res4.get("success") is True

    # 5. create_keys
    res5 = helper_client.execute_action("create_keys", {"key_name": "teacher"})
    assert res5.get("success") is True

    # 6. export_public_key
    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as tf:
        pub_path = tf.name
    res6 = helper_client.execute_action("export_public_key", {"key_name": "teacher", "dest_path": pub_path})
    assert res6.get("success") is True

    # 7. import_public_key
    res7 = helper_client.execute_action("import_public_key", {"key_name": "teacher", "src_path": pub_path})
    assert res7.get("success") is True

    # 8. purge_private_keys
    res8 = helper_client.execute_action("purge_private_keys", {"key_name": "teacher"})
    assert res8.get("success") is True

    # 9. rotate_keys
    res9 = helper_client.execute_action("rotate_keys", {"key_name": "teacher"})
    assert res9.get("success") is True

    # 10. push_to_slave
    res10 = helper_client.execute_action(
        "push_to_slave",
        {"target_host": "127.0.0.1", "public_key_path": pub_path, "role": "Slave"},
    )
    assert res10.get("success") is True

    # 11. export_config
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        cfg_path = tf.name
    res11 = helper_client.execute_action("export_config", {"dest_path": cfg_path})
    assert res11.get("success") is True

    # 12. restore_config
    res12 = helper_client.execute_action("restore_config", {"src_path": cfg_path})
    assert res12.get("success") is True
