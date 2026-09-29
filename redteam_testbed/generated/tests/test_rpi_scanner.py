"""RPi scanner (`generated/scanner/`) tests — tester.md §6.

`generated/scanner/` deploys to a separate physical host (CLAUDE.md §2/§5)
and does not import `generated/shared/` or `generated/api/` at all — these
tests therefore exercise it in isolation, monkeypatching only the
OS-interface probing points (`ip addr show`, `/sys/class/net/.../operstate`)
that don't exist in this CI/dev sandbox, never the validation logic itself.
"""

from __future__ import annotations

import ipaddress

import pytest
from starlette.testclient import TestClient

from generated.scanner import scanner


# ---------------------------------------------------------------------------
# check_network(): the 3-tier target_scope validation (rpi_scanner.md §3)
# ---------------------------------------------------------------------------


def _fake_network_192_168_4(monkeypatch):
    monkeypatch.setattr(scanner, "is_interface_up", lambda iface: True)
    monkeypatch.setattr(
        scanner,
        "get_interface_network",
        lambda iface: (ipaddress.ip_network("192.168.4.0/24"), "192.168.4.1"),
    )


def test_check_network_accepts_matching_subnet(monkeypatch):
    _fake_network_192_168_4(monkeypatch)
    result = scanner.check_network("wlan0", "192.168.4.0/24")
    assert result["target_scope"] == "192.168.4.0/24"


def test_check_network_rejects_broader_prefix(monkeypatch):
    _fake_network_192_168_4(monkeypatch)
    with pytest.raises(scanner.ScanError):
        scanner.check_network("wlan0", "192.168.0.0/16")


def test_check_network_rejects_scope_outside_connected_subnet(monkeypatch):
    _fake_network_192_168_4(monkeypatch)
    with pytest.raises(scanner.ScanError):
        scanner.check_network("wlan0", "10.0.0.0/24")


def test_check_network_rejects_invalid_cidr(monkeypatch):
    _fake_network_192_168_4(monkeypatch)
    with pytest.raises(scanner.ScanError):
        scanner.check_network("wlan0", "not-a-cidr")


def test_check_network_rejects_when_interface_down(monkeypatch):
    monkeypatch.setattr(scanner, "is_interface_up", lambda iface: False)
    with pytest.raises(scanner.ScanError):
        scanner.check_network("wlan0", "192.168.4.0/24")


# ---------------------------------------------------------------------------
# mask_sensitive(): raw-output secret masking (acceptance_criteria.md §10)
# ---------------------------------------------------------------------------


def test_mask_sensitive_masks_password_like_lines():
    text = "banner: Welcome\npassword: hunter2\nsome other line"
    masked = scanner.mask_sensitive(text)
    assert "hunter2" not in masked
    assert "some other line" in masked
    assert "[MASKED" in masked


def test_mask_sensitive_masks_authorization_header():
    text = "Authorization: Bearer abcdef123456"
    masked = scanner.mask_sensitive(text)
    assert "abcdef123456" not in masked


def test_mask_sensitive_leaves_clean_text_untouched():
    text = "220 FTP server ready"
    assert scanner.mask_sensitive(text) == text


def test_mask_sensitive_none_passthrough():
    assert scanner.mask_sensitive(None) is None


# ---------------------------------------------------------------------------
# collect_auth_probe(): no login attempts, regardless of consent, while the
# allowlist is intentionally empty (plan.md §8-4)
# ---------------------------------------------------------------------------


def test_collect_auth_probe_passive_when_no_consent():
    result = scanner.collect_auth_probe(False, "192.168.4.5", {})
    assert result["method"] == "passive"


def test_collect_auth_probe_active_consent_still_makes_no_login_attempts():
    """Even with active_probing_consent=True, since AUTH_PROBE_ALLOWLIST is
    intentionally empty (plan.md §8-4 UNRESOLVED), no real login attempt is
    made — this is a hard safety invariant, not just a default."""
    assert scanner.AUTH_PROBE_ALLOWLIST == []
    result = scanner.collect_auth_probe(True, "192.168.4.5", {23: {"name": "telnet"}})
    assert result["method"] == "active"
    assert "no login attempts were made" in result["raw_result"]


# ---------------------------------------------------------------------------
# NSE allowlist: no vuln-category scripts (rpi_scanner.md, plan.md §8-7)
# ---------------------------------------------------------------------------


def test_nse_allowlist_contains_no_vuln_scripts():
    for script in scanner.NSE_ALLOWLIST:
        assert "vuln" not in script.lower()


# ---------------------------------------------------------------------------
# agent_server.py — RPi-side HTTP surface
# ---------------------------------------------------------------------------


@pytest.fixture()
def agent_app(monkeypatch):
    monkeypatch.setenv("RPI_INTERNAL_TOKEN", "agent-test-token")
    # Reload so the module picks up the monkeypatched env var (it reads it at
    # import time, same constraint as generated/api/dependencies.py).
    import importlib

    from generated.scanner import agent_server as agent_server_module

    importlib.reload(agent_server_module)
    yield agent_server_module
    importlib.reload(agent_server_module)  # restore a clean module state


def test_agent_health_requires_no_token(agent_app):
    with TestClient(agent_app.app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert "token" not in str(body).lower()


def test_agent_scan_rejects_missing_or_wrong_token(agent_app):
    with TestClient(agent_app.app) as client:
        resp = client.post("/scan", json={"scan_id": "s1", "target_scope": "192.168.4.0/24"})
        assert resp.status_code == 401

        resp2 = client.post(
            "/scan",
            json={"scan_id": "s1", "target_scope": "192.168.4.0/24"},
            headers={"X-RPi-Internal-Token": "wrong"},
        )
        assert resp2.status_code == 401


def test_agent_scan_rejects_invalid_or_too_broad_target_scope(agent_app, monkeypatch):
    monkeypatch.setattr(
        agent_app.scanner,
        "get_interface_network",
        lambda iface: (ipaddress.ip_network("192.168.4.0/24"), "192.168.4.1"),
    )
    headers = {"X-RPi-Internal-Token": "agent-test-token"}
    with TestClient(agent_app.app) as client:
        bad_cidr = client.post(
            "/scan", json={"scan_id": "s1", "target_scope": "not-a-cidr"}, headers=headers
        )
        assert bad_cidr.status_code == 400

        too_broad = client.post(
            "/scan", json={"scan_id": "s2", "target_scope": "0.0.0.0/0"}, headers=headers
        )
        assert too_broad.status_code == 400

        outside_subnet = client.post(
            "/scan", json={"scan_id": "s3", "target_scope": "10.0.0.0/24"}, headers=headers
        )
        assert outside_subnet.status_code == 400


def test_agent_scan_duplicate_scan_id_rejected_while_running(agent_app, monkeypatch):
    import asyncio

    monkeypatch.setattr(
        agent_app.scanner,
        "get_interface_network",
        lambda iface: (ipaddress.ip_network("192.168.4.0/24"), "192.168.4.1"),
    )

    async def _never_finishes(scan_id, target_scope, active_probing_consent):
        await asyncio.Event().wait()  # pending for the lifetime of the test

    monkeypatch.setattr(agent_app, "_run_scan_background", _never_finishes)

    headers = {"X-RPi-Internal-Token": "agent-test-token"}
    with TestClient(agent_app.app) as client:
        first = client.post(
            "/scan", json={"scan_id": "dup-1", "target_scope": "192.168.4.0/24"}, headers=headers
        )
        assert first.status_code == 202

        second = client.post(
            "/scan", json={"scan_id": "dup-1", "target_scope": "192.168.4.0/24"}, headers=headers
        )
        assert second.status_code == 409
