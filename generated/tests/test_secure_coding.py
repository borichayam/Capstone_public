"""Security regression tests requested by generated/secure_coding_report.md.

SC-002 (CWE-754, backend_api): `fetch_rpi_health_version` must reject a
`/health` body that is valid JSON but not an object (list / string / null /
number / bool) with ValueError (not AttributeError), and `poll_rpi_health_once`
must isolate that failure to the offending Home only — other Homes in the same
polling cycle must still have their `rpi_agent_status` upserted.

No real network I/O: every `httpx.AsyncClient` created inside
`generated.api.dependencies` is forced onto an `httpx.MockTransport`. Hosts the
fake does not know (e.g. Homes created by other test modules that also have an
`rpi_ip_address`) get a 503, so they are skipped by the poller exactly like an
unreachable RPi would be.
"""

from __future__ import annotations

import json
import logging
import secrets

import httpx
import pytest

from generated.api import dependencies as deps
from generated.shared import db as data_db

pytestmark = pytest.mark.asyncio

_SENTINEL = "SC002-SENTINEL-BODY-do-not-log"

NON_DICT_BODIES = [
    pytest.param([], id="empty-list"),
    pytest.param(["x", _SENTINEL], id="list"),
    pytest.param("x", id="string"),
    pytest.param(_SENTINEL, id="sentinel-string"),
    pytest.param(None, id="null"),
    pytest.param(123, id="number"),
    pytest.param(True, id="bool"),
]


def _unique_private_ip() -> str:
    # 192.168.0.0/16 (RFC1918) — stays inside the SC-001 proposed allowlist too.
    return f"192.168.{secrets.randbelow(250) + 2}.{secrets.randbelow(250) + 2}"


def _install_fake_rpi(monkeypatch, responses: dict[str, object]) -> list[str]:
    """Route every httpx.AsyncClient to a MockTransport.

    `responses` maps host -> JSON-serialisable body (served with 200 and
    application/json). Unknown hosts get 503. Returns the list of requested
    hosts so tests can assert which RPis were contacted.
    """
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(request.url.host)
        assert request.url.path == "/health"
        if request.url.host in responses:
            return httpx.Response(
                200,
                content=json.dumps(responses[request.url.host]).encode(),
                headers={"Content-Type": "application/json"},
            )
        return httpx.Response(503, json={"detail": "unknown fake host"})

    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    class _MockedAsyncClient(real_async_client):  # type: ignore[misc, valid-type]
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = transport
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(deps.httpx, "AsyncClient", _MockedAsyncClient)
    return requested


async def _create_home_with_rpi_ip(rpi_ip: str) -> int:
    async with data_db.get_connection() as conn:
        async with data_db.transaction(conn):
            user_id = await data_db.create_user(
                conn, f"sc002_{secrets.token_hex(8)}@example.com", "not-a-real-hash"
            )
            home_id = await data_db.create_home(conn, user_id, "SC-002 Home", rpi_ip_address=rpi_ip)
    return home_id


async def _agent_status(home_id: int):
    async with data_db.get_connection() as conn:
        return await data_db.get_rpi_agent_status(conn, home_id)


# ---------------------------------------------------------------------------
# 1. fetch_rpi_health_version: non-dict JSON -> ValueError (never AttributeError)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("body", NON_DICT_BODIES)
async def test_sc002_fetch_health_rejects_non_dict_json_with_value_error(monkeypatch, body):
    ip = _unique_private_ip()
    requested = _install_fake_rpi(monkeypatch, {ip: body})

    with pytest.raises(ValueError) as excinfo:
        await deps.fetch_rpi_health_version(ip)

    assert not isinstance(excinfo.value, AttributeError)
    # The error message must not echo the untrusted response body.
    assert _SENTINEL not in str(excinfo.value)
    assert requested == [ip]


async def test_sc002_fetch_health_accepts_dict_and_returns_version(monkeypatch):
    ip = _unique_private_ip()
    _install_fake_rpi(monkeypatch, {ip: {"status": "ok", "version": "0.1.0"}})
    assert await deps.fetch_rpi_health_version(ip) == "0.1.0"


async def test_sc002_fetch_health_dict_without_version_returns_none(monkeypatch):
    ip = _unique_private_ip()
    _install_fake_rpi(monkeypatch, {ip: {"status": "ok"}})
    assert await deps.fetch_rpi_health_version(ip) is None


# ---------------------------------------------------------------------------
# 2. poll_rpi_health_once: a non-dict reply from one Home does not abort the cycle
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_body", NON_DICT_BODIES)
async def test_sc002_poll_isolates_non_dict_health_to_failing_home(monkeypatch, bad_body):
    good_before_ip = _unique_private_ip()
    bad_ip = _unique_private_ip()
    good_after_ip = _unique_private_ip()
    while len({good_before_ip, bad_ip, good_after_ip}) < 3:
        bad_ip = _unique_private_ip()
        good_after_ip = _unique_private_ip()

    # Creation order == SELECT order (ascending id): good, bad, good.
    # The Home *after* the bad one is the actual SC-002 regression target.
    good_before_home = await _create_home_with_rpi_ip(good_before_ip)
    bad_home = await _create_home_with_rpi_ip(bad_ip)
    good_after_home = await _create_home_with_rpi_ip(good_after_ip)

    requested = _install_fake_rpi(
        monkeypatch,
        {
            good_before_ip: {"status": "ok", "version": "0.1.0"},
            bad_ip: bad_body,
            good_after_ip: {"status": "ok", "version": "0.2.0"},
        },
    )

    # Must not raise (previously AttributeError escaped and aborted the loop).
    await deps.poll_rpi_health_once()

    assert {good_before_ip, bad_ip, good_after_ip}.issubset(set(requested))

    before = await _agent_status(good_before_home)
    assert before is not None
    assert before["ip_address"] == good_before_ip
    assert before["agent_version"] == "0.1.0"
    assert before["last_heartbeat_at"] is not None

    after = await _agent_status(good_after_home)
    assert after is not None
    assert after["ip_address"] == good_after_ip
    assert after["agent_version"] == "0.2.0"
    assert after["last_heartbeat_at"] is not None

    assert await _agent_status(bad_home) is None


async def test_sc002_poll_does_not_overwrite_existing_status_of_failing_home(monkeypatch):
    """A Home that already had a heartbeat must keep its previous row untouched
    when its RPi starts returning a non-object body (no fake 'online' refresh)."""
    bad_ip = _unique_private_ip()
    good_ip = _unique_private_ip()
    while good_ip == bad_ip:
        good_ip = _unique_private_ip()
    bad_home = await _create_home_with_rpi_ip(bad_ip)
    good_home = await _create_home_with_rpi_ip(good_ip)

    async with data_db.get_connection() as conn:
        async with data_db.transaction(conn):
            await data_db.upsert_rpi_agent_status(conn, bad_home, bad_ip, "0.0.9-old")
    previous = dict(await _agent_status(bad_home))

    _install_fake_rpi(
        monkeypatch,
        {bad_ip: [_SENTINEL], good_ip: {"status": "ok", "version": "0.1.0"}},
    )
    await deps.poll_rpi_health_once()

    assert dict(await _agent_status(bad_home)) == previous
    good = await _agent_status(good_home)
    assert good is not None and good["agent_version"] == "0.1.0"


# ---------------------------------------------------------------------------
# 3. Logging: the untrusted response body never reaches the logs
# ---------------------------------------------------------------------------


async def test_sc002_poll_failure_log_does_not_contain_response_body(monkeypatch, caplog):
    bad_ip = _unique_private_ip()
    bad_home = await _create_home_with_rpi_ip(bad_ip)
    _install_fake_rpi(monkeypatch, {bad_ip: [_SENTINEL, {"secret": _SENTINEL}]})

    with caplog.at_level(logging.DEBUG):
        await deps.poll_rpi_health_once()

    assert _SENTINEL not in caplog.text
    for record in caplog.records:
        assert _SENTINEL not in record.getMessage()
        if record.exc_info:
            assert _SENTINEL not in str(record.exc_info[1])

    failure_records = [
        r
        for r in caplog.records
        if "rpi_health_poll_unreachable" in r.getMessage() and f"home_id={bad_home}" in r.getMessage()
    ]
    assert len(failure_records) == 1
    assert "ValueError" in failure_records[0].getMessage()
    # Not logged via logger.exception (which would attach a traceback).
    assert failure_records[0].exc_info is None
    assert await _agent_status(bad_home) is None
