"""Pytest fixtures shared by the whole SafeHome test suite.

IMPORTANT ordering constraint: `generated/api/dependencies.py` and
`generated/shared/db.py` read several environment variables (JWT_SECRET,
RPI_INTERNAL_TOKEN, SAFEHOME_DB_PATH, ...) at *module import time* (module
level constants), not lazily. That means these variables MUST be set before
`generated.api.main` (which imports `generated.api.dependencies`) is imported
anywhere in the test session. pytest guarantees this conftest.py is imported
before any test module in this directory, so all env setup happens here at
module level (top of file), not inside a fixture function body.

Tester does not modify any implementation code — this file only wires up an
isolated SQLite database file and an ASGI test client against the *existing*
`generated.api.main:app`.
"""

from __future__ import annotations

import asyncio
import os
import pathlib
import sys
import tempfile
import uuid

import pytest
import pytest_asyncio

# ---------------------------------------------------------------------------
# 0. Make `generated` importable regardless of pytest's rootdir/invocation cwd.
# ---------------------------------------------------------------------------

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# ---------------------------------------------------------------------------
# 1. Test-only environment (never real secrets — CLAUDE.md 10번 절대금지 6).
#    A fresh, throwaway SQLite file per test *session* (not the dev/prod DB).
# ---------------------------------------------------------------------------

_TEST_DB_PATH = pathlib.Path(tempfile.gettempdir()) / f"safehome_pytest_{uuid.uuid4().hex}.db"

os.environ["SAFEHOME_DB_PATH"] = str(_TEST_DB_PATH)
os.environ["JWT_SECRET"] = "pytest-only-jwt-secret-not-a-real-secret"
os.environ["JWT_EXPIRE_MINUTES"] = "30"
os.environ["JWT_REMEMBER_EXPIRE_MINUTES"] = "43200"  # 30 days, must differ from JWT_EXPIRE_MINUTES
os.environ["RPI_INTERNAL_TOKEN"] = "pytest-only-rpi-token-not-a-real-secret"
os.environ.setdefault("OPENAI_API_KEY", "")  # no real LLM calls in tests unless a test overrides
os.environ["CORS_ALLOWED_ORIGINS"] = "*"
os.environ["SCAN_RUNNING_TIMEOUT_MINUTES"] = "15"

import httpx  # noqa: E402

from generated.shared import db as data_db  # noqa: E402
from generated.api.main import app  # noqa: E402

TEST_RPI_TOKEN = os.environ["RPI_INTERNAL_TOKEN"]
TEST_DB_PATH = str(_TEST_DB_PATH)


def unique_email() -> str:
    # NOTE: EmailStr(email-validator) rejects reserved/special-use TLDs like
    # `.test`/`.local` as "not deliverable" even with syntactically valid
    # addresses, so pytest uses `example.com` (also IANA-reserved for
    # documentation, but accepted by email-validator's deliverability check)
    # purely as a realistic-looking placeholder domain — no real mail is ever
    # sent (signup/login never trigger outbound email in this codebase; see
    # plan.md 8-6 UNRESOLVED on password-reset email delivery).
    return f"user_{uuid.uuid4().hex}@example.com"


def auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# 2. Session-level DB lifecycle
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session", autouse=True)
def _init_test_db():
    asyncio.run(data_db.init_db(TEST_DB_PATH))
    yield
    try:
        pathlib.Path(TEST_DB_PATH).unlink()
    except OSError:
        pass


@pytest_asyncio.fixture
async def conn():
    """Raw DB connection for tests that need to seed data the API has no
    endpoint for (e.g. inserting a SecurityIssue directly), or to assert on
    persisted rows the API does not expose.
    """
    async with data_db.get_connection(TEST_DB_PATH) as c:
        yield c


# ---------------------------------------------------------------------------
# 3. HTTP client (ASGI transport — no real network/socket involved)
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def client():
    # `raise_app_exceptions=False`: Starlette's ServerErrorMiddleware always
    # sends the registered 500 response *and* re-raises the original
    # exception afterwards "to allow test clients to optionally raise the
    # error" (starlette/middleware/errors.py). A real ASGI server (uvicorn)
    # only ever sees the sent response, not the re-raise — so tests that
    # want to assert on "does an unhandled exception in a handler still
    # produce a safe 500 without leaking internals" need this flag, or every
    # such test would fail with a raised Python exception instead of a
    # response object. This matches real production client-facing behavior.
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        yield c


# ---------------------------------------------------------------------------
# 4. User / Home helpers
# ---------------------------------------------------------------------------


@pytest_asyncio.fixture
async def signed_up_user(client):
    """Fresh user: {email, password, user_id, token}."""
    email = unique_email()
    password = "CorrectHorseBattery1"
    resp = await client.post("/api/auth/signup", json={"email": email, "password": password})
    assert resp.status_code == 201, resp.text
    user_id = resp.json()["id"]
    login = await client.post(
        "/api/auth/login", json={"email": email, "password": password, "remember_me": False}
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]
    return {"email": email, "password": password, "user_id": user_id, "token": token}


@pytest_asyncio.fixture
async def second_user(client):
    """A second, independent user — used for IDOR/ownership tests."""
    email = unique_email()
    password = "AnotherHorseBattery2"
    resp = await client.post("/api/auth/signup", json={"email": email, "password": password})
    assert resp.status_code == 201, resp.text
    user_id = resp.json()["id"]
    login = await client.post(
        "/api/auth/login", json={"email": email, "password": password, "remember_me": False}
    )
    token = login.json()["access_token"]
    return {"email": email, "password": password, "user_id": user_id, "token": token}


@pytest_asyncio.fixture
async def home(client, signed_up_user):
    resp = await client.post(
        "/api/homes", json={"name": "Test Home"}, headers=auth_headers(signed_up_user["token"])
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


@pytest_asyncio.fixture
async def home_with_agent(client, signed_up_user, home, conn):
    """Home with a fake RPi agent already registered (ip_address set), so
    `POST /api/homes/{home_id}/scans` does not 409 on "no RPi agent yet".
    """
    async with data_db.transaction(conn):
        await data_db.upsert_rpi_agent_status(conn, home["id"], "192.168.99.10", "0.1.0-test")
    return home
