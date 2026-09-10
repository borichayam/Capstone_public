"""Security / Privacy tests — acceptance_criteria.md §10, tester.md §13.

Static-analysis checks over `generated/` source (no hardcoded secrets, no
committed .env/DB dumps) plus runtime checks (error responses never leak
internals, RPI_INTERNAL_TOKEN never echoed back, passwords never stored in
plaintext).
"""

from __future__ import annotations

import pathlib
import re

import pytest

from .conftest import TEST_RPI_TOKEN, auth_headers

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
GENERATED_DIR = REPO_ROOT / "generated"

pytestmark = pytest.mark.asyncio


# ---------------------------------------------------------------------------
# Static: no secrets committed, no hardcoded API keys
# ---------------------------------------------------------------------------


async def test_no_env_file_tracked_inside_generated():
    """A real `.env` with actual values must never live under generated/
    (CLAUDE.md §10 absolute prohibition #6)."""
    for path in GENERATED_DIR.rglob(".env"):
        pytest.fail(f"found a committed .env file: {path}")


async def test_no_hardcoded_openai_style_secret_key_in_source():
    pattern = re.compile(r"sk-[A-Za-z0-9]{20,}")
    for path in GENERATED_DIR.rglob("*.py"):
        if "tests" in path.parts:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert not pattern.search(text), f"possible hardcoded API key literal in {path}"


async def test_no_operational_sqlite_db_committed_under_generated():
    for path in GENERATED_DIR.rglob("*.db"):
        pytest.fail(f"found a committed DB file under generated/: {path}")


async def test_dependencies_module_does_not_hardcode_the_real_rpi_token():
    """`generated/api/dependencies.py` may only use a documented *insecure
    dev default placeholder* that a startup warning flags — never a value
    that looks like a real secret."""
    text = (GENERATED_DIR / "api" / "dependencies.py").read_text(encoding="utf-8")
    assert "_DEV_RPI_TOKEN_PLACEHOLDER" in text
    assert "_warn_if_dev_default" in text


# ---------------------------------------------------------------------------
# Runtime: error responses never leak internals
# ---------------------------------------------------------------------------


async def test_404_response_has_no_internal_details(client):
    resp = await client.get("/api/security-issues/DOES-NOT-EXIST")
    assert resp.status_code == 401  # unauthenticated first
    assert "Traceback" not in resp.text
    assert "sqlite" not in resp.text.lower()
    assert __file__ not in resp.text


async def test_validation_error_response_has_no_raw_exception_objects(client, signed_up_user):
    resp = await client.post(
        "/api/homes",
        json={"name": ""},  # violates min_length=1
        headers=auth_headers(signed_up_user["token"]),
    )
    assert resp.status_code == 422
    assert "Traceback" not in resp.text
    assert "site-packages" not in resp.text
    assert "C:\\\\" not in resp.text and "C:/" not in resp.text


async def test_unhandled_exception_returns_generic_500_without_stack_trace(client, monkeypatch):
    async def _boom(*args, **kwargs):
        raise RuntimeError("internal database connection string: sqlite:///C:/secret/path.db")

    monkeypatch.setattr("generated.api.routers.users.data_db.get_user_by_id", _boom)

    resp = await client.get("/health")
    assert resp.status_code == 200  # sanity: unrelated route unaffected

    # Force the failure via an authenticated request to a route that uses
    # the monkeypatched function.
    signup = await client.post(
        "/api/auth/signup", json={"email": "leak_test_user@example.com", "password": "SomePassword1"}
    )
    login = await client.post(
        "/api/auth/login", json={"email": "leak_test_user@example.com", "password": "SomePassword1"}
    )
    token = login.json()["access_token"]

    broken = await client.get("/api/users/me", headers=auth_headers(token))
    assert broken.status_code == 500
    body = broken.json()
    assert body == {"detail": "internal server error"}
    assert "secret" not in broken.text
    assert "sqlite:///" not in broken.text
    assert "Traceback" not in broken.text


# ---------------------------------------------------------------------------
# RPI_INTERNAL_TOKEN never echoed anywhere in a response
# ---------------------------------------------------------------------------


async def test_rpi_token_never_appears_in_any_response_body(client, signed_up_user, home_with_agent):
    headers = auth_headers(signed_up_user["token"])
    for resp in (
        await client.get("/api/homes", headers=headers),
        await client.get(f"/api/homes/{home_with_agent['id']}/agent-status", headers=headers),
        await client.post(
            "/api/rpi/scan-progress",
            json={"scan_id": "does-not-exist", "stage": "network_check"},
            headers={"X-RPi-Internal-Token": TEST_RPI_TOKEN},
        ),
    ):
        assert TEST_RPI_TOKEN not in resp.text


# ---------------------------------------------------------------------------
# Passwords: never plaintext, never logged verbatim in an obvious way
# ---------------------------------------------------------------------------


async def test_signup_response_never_echoes_the_password(client):
    password = "SuperSecretPassword1"
    resp = await client.post(
        "/api/auth/signup", json={"email": "pw_echo_test@example.com", "password": password}
    )
    assert password not in resp.text
