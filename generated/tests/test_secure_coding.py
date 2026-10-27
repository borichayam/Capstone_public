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


# ===========================================================================
# SC-001 (CWE-918 SSRF / CWE-522 credential exposure, backend_api)
#
# `build_rpi_base_url` (used by both `trigger_rpi_scan` -- which attaches the
# `X-RPi-Internal-Token` header -- and `fetch_rpi_health_version`) must only
# accept a private RFC1918 IPv4 destination (10/8, 172.16/12, 192.168/16).
# Anything else (public, loopback, link-local/cloud-metadata, unspecified,
# broadcast, IPv6, hostnames, host:port, empty) -> BadRequestError, *before*
# any outbound HTTP request is built, so the internal token never leaves the
# backend toward an unapproved host.
# ===========================================================================

from generated.api.errors import BadRequestError  # noqa: E402

from .conftest import TEST_RPI_TOKEN, auth_headers  # noqa: E402

SC001_ALLOWED_IPS = [
    pytest.param("10.0.0.1", id="10-low"),
    pytest.param("10.255.255.254", id="10-high"),
    pytest.param("172.16.0.1", id="172.16-lower-edge"),
    pytest.param("172.31.255.254", id="172.31-upper-edge"),
    pytest.param("192.168.0.1", id="192.168-low"),
    pytest.param("192.168.255.254", id="192.168-high"),
]

SC001_DENIED_PUBLIC_OR_SPECIAL_IPV4 = [
    pytest.param("8.8.8.8", id="public-8.8.8.8"),
    pytest.param("172.32.0.1", id="public-172.32-just-above-12"),
    pytest.param("172.15.255.255", id="public-172.15-just-below-12"),
    pytest.param("127.0.0.1", id="loopback"),
    pytest.param("169.254.169.254", id="link-local-metadata"),
    pytest.param("0.0.0.0", id="unspecified"),
    pytest.param("255.255.255.255", id="broadcast"),
]

SC001_DENIED_IPV6 = [
    pytest.param("::1", id="ipv6-loopback"),
    pytest.param("fe80::1", id="ipv6-link-local"),
    pytest.param("2001:db8::1", id="ipv6-doc"),
]

SC001_DENIED_MALFORMED = [
    pytest.param("evil.com", id="hostname"),
    pytest.param("10.0.0.1:80", id="host-port"),
    pytest.param("", id="empty"),
]

SC001_ALL_DENIED = SC001_DENIED_PUBLIC_OR_SPECIAL_IPV4 + SC001_DENIED_IPV6 + SC001_DENIED_MALFORMED


def _install_counting_transport(monkeypatch) -> list[httpx.Request]:
    """Route every httpx.AsyncClient in deps to a MockTransport that records
    every request and answers 202 (so an *allowed* trigger succeeds)."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(202, json={"scan_id": "x", "status": "accepted"})

    transport = httpx.MockTransport(handler)
    real_async_client = httpx.AsyncClient

    class _MockedAsyncClient(real_async_client):  # type: ignore[misc, valid-type]
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = transport
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(deps.httpx, "AsyncClient", _MockedAsyncClient)
    return seen


# ---------------------------------------------------------------------------
# SC-001 / 1. allowed private IPv4 -> expected base URL
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ip", SC001_ALLOWED_IPS)
async def test_sc001_build_rpi_base_url_accepts_rfc1918_ipv4(ip):
    assert deps.build_rpi_base_url(ip) == f"{deps.RPI_AGENT_SCHEME}://{ip}:{deps.RPI_AGENT_PORT}"


# ---------------------------------------------------------------------------
# SC-001 / 2. denied destinations -> BadRequestError
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ip", SC001_DENIED_PUBLIC_OR_SPECIAL_IPV4 + SC001_DENIED_IPV6)
async def test_sc001_build_rpi_base_url_rejects_non_private_address(ip):
    with pytest.raises(BadRequestError) as excinfo:
        deps.build_rpi_base_url(ip)
    assert excinfo.value.status_code == 400
    assert excinfo.value.detail == "registered RPi IP address is not an allowed private address"


@pytest.mark.parametrize("ip", SC001_DENIED_MALFORMED)
async def test_sc001_build_rpi_base_url_rejects_malformed_address(ip):
    with pytest.raises(BadRequestError) as excinfo:
        deps.build_rpi_base_url(ip)
    assert excinfo.value.status_code == 400
    assert excinfo.value.detail == "registered RPi IP address is invalid"


# ---------------------------------------------------------------------------
# SC-001 / 3. the internal token is never sent toward a denied destination
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("ip", SC001_ALL_DENIED)
async def test_sc001_trigger_rpi_scan_sends_no_request_to_denied_ip(monkeypatch, ip):
    seen = _install_counting_transport(monkeypatch)
    with pytest.raises(BadRequestError):
        await deps.trigger_rpi_scan(
            ip, scan_id="sc001-scan", target_scope="10.0.0.0/24", active_probing_consent=False
        )
    assert seen == []  # zero outbound requests -> token never left the backend


@pytest.mark.parametrize("ip", SC001_ALL_DENIED)
async def test_sc001_fetch_health_sends_no_request_to_denied_ip(monkeypatch, ip):
    seen = _install_counting_transport(monkeypatch)
    with pytest.raises(BadRequestError):
        await deps.fetch_rpi_health_version(ip)
    assert seen == []


async def test_sc001_trigger_rpi_scan_still_works_for_private_ip(monkeypatch):
    """Positive control: the allowlist must not break the legitimate path."""
    seen = _install_counting_transport(monkeypatch)
    await deps.trigger_rpi_scan(
        "192.168.77.10",
        scan_id="sc001-ok",
        target_scope="192.168.77.0/24",
        active_probing_consent=False,
    )
    assert len(seen) == 1
    req = seen[0]
    assert req.method == "POST"
    assert req.url.host == "192.168.77.10"
    assert req.url.path == "/scan"
    assert req.headers["X-RPi-Internal-Token"] == TEST_RPI_TOKEN


# ---------------------------------------------------------------------------
# SC-001 / 4. API path: POST /api/homes/{id}/scans with a denied agent IP
# ---------------------------------------------------------------------------

SC001_API_DENIED_VALID_IP = [
    pytest.param("8.8.8.8", id="public"),
    pytest.param("169.254.169.254", id="link-local-metadata"),
    pytest.param("127.0.0.1", id="loopback"),
    pytest.param("::1", id="ipv6-loopback"),
]


def _assert_safe_error_body(resp: httpx.Response) -> None:
    body = resp.json()
    assert set(body.keys()) == {"detail"}
    text = resp.text
    for marker in ("Traceback", 'File "', ".py", "generated", "dependencies", "BadRequestError"):
        assert marker not in text
    assert TEST_RPI_TOKEN not in text


async def _set_agent_ip(home_id: int, ip: str) -> None:
    async with data_db.get_connection() as c:
        async with data_db.transaction(c):
            await data_db.upsert_rpi_agent_status(c, home_id, ip, "0.1.0-test")


@pytest.mark.parametrize("ip", SC001_API_DENIED_VALID_IP)
async def test_sc001_api_scan_start_with_denied_agent_ip_returns_400_and_fails_job(
    client, signed_up_user, home, monkeypatch, ip
):
    seen = _install_counting_transport(monkeypatch)
    await _set_agent_ip(home["id"], ip)
    headers = auth_headers(signed_up_user["token"])

    resp = await client.post(f"/api/homes/{home['id']}/scans", json={}, headers=headers)

    assert resp.status_code == 400, resp.text
    assert resp.json()["detail"] == "registered RPi IP address is not an allowed private address"
    _assert_safe_error_body(resp)
    assert seen == []  # no outbound request, so no token leak

    async with data_db.get_connection() as c:
        jobs = await data_db.list_scan_jobs_by_home(c, home["id"])
    assert len(jobs) == 1
    assert jobs[0]["status"] == "failed"

    # The failed job must not block a later scan (no lingering RUNNING job):
    # once the agent re-registers with a private IP the scan can start.
    await _set_agent_ip(home["id"], "192.168.88.10")
    ok = await client.post(f"/api/homes/{home['id']}/scans", json={}, headers=headers)
    assert ok.status_code == 202, ok.text
    assert len(seen) == 1 and seen[0].url.host == "192.168.88.10"


@pytest.mark.parametrize("ip", ["evil.com", "10.0.0.1:80"])
async def test_sc001_api_scan_start_with_malformed_agent_ip_returns_400_without_request(
    client, signed_up_user, home, monkeypatch, ip
):
    """Malformed IPs are already rejected by `derive_target_scope_from_rpi_ip`
    before a job is created; must still be a safe 400 with zero outbound
    requests and no QUEUED/RUNNING job left behind."""
    seen = _install_counting_transport(monkeypatch)
    await _set_agent_ip(home["id"], ip)
    headers = auth_headers(signed_up_user["token"])

    resp = await client.post(f"/api/homes/{home['id']}/scans", json={}, headers=headers)

    assert resp.status_code == 400, resp.text
    _assert_safe_error_body(resp)
    assert seen == []
    async with data_db.get_connection() as c:
        jobs = await data_db.list_scan_jobs_by_home(c, home["id"])
    assert all(j["status"] not in ("queued", "running") for j in jobs)


# ---------------------------------------------------------------------------
# SC-001 / 5. health poller: denied Homes are skipped, others still upserted
# ---------------------------------------------------------------------------


async def _force_home_rpi_ip(home_id: int, ip: str) -> None:
    """Simulate a legacy/tampered row: the data layer only validates IPv4
    syntax on write (and rejects IPv6), so write the column directly to
    exercise the backend's own destination check."""
    async with data_db.get_connection() as c:
        async with data_db.transaction(c):
            await c.execute("UPDATE homes SET rpi_ip_address = ? WHERE id = ?", (ip, home_id))


@pytest.mark.parametrize(
    "denied_ip",
    [
        pytest.param("8.8.8.8", id="public"),
        pytest.param("169.254.169.254", id="link-local-metadata"),
        pytest.param("::1", id="ipv6-loopback"),
        pytest.param("2001:db8::1", id="ipv6-doc"),
    ],
)
async def test_sc001_poll_skips_denied_home_and_updates_neighbours(monkeypatch, caplog, denied_ip):
    good_before_ip = _unique_private_ip()
    good_after_ip = _unique_private_ip()
    while good_after_ip == good_before_ip:
        good_after_ip = _unique_private_ip()

    # Creation order == SELECT order (ascending id): good, denied, good.
    good_before_home = await _create_home_with_rpi_ip(good_before_ip)
    denied_home = await _create_home_with_rpi_ip(_unique_private_ip())
    await _force_home_rpi_ip(denied_home, denied_ip)
    good_after_home = await _create_home_with_rpi_ip(good_after_ip)

    # The denied Home already had a status row; it must stay untouched.
    async with data_db.get_connection() as c:
        async with data_db.transaction(c):
            await data_db.upsert_rpi_agent_status(c, denied_home, "192.168.200.200", "0.0.9-old")
    previous = dict(await _agent_status(denied_home))

    requested = _install_fake_rpi(
        monkeypatch,
        {
            good_before_ip: {"status": "ok", "version": "1.0.0"},
            good_after_ip: {"status": "ok", "version": "2.0.0"},
            # Even if something answered at the denied address it must never be asked.
            denied_ip: {"status": "ok", "version": "evil"},
        },
    )

    with caplog.at_level(logging.DEBUG):
        await deps.poll_rpi_health_once()  # must not raise

    # Zero requests toward the denied destination.
    assert not {denied_ip, f"[{denied_ip}]"}.intersection(requested)
    assert {good_before_ip, good_after_ip}.issubset(set(requested))

    before = await _agent_status(good_before_home)
    assert before is not None
    assert before["agent_version"] == "1.0.0"
    assert before["ip_address"] == good_before_ip
    after = await _agent_status(good_after_home)
    assert after is not None
    assert after["agent_version"] == "2.0.0"
    assert after["ip_address"] == good_after_ip

    assert dict(await _agent_status(denied_home)) == previous

    failure_records = [
        r
        for r in caplog.records
        if "rpi_health_poll_unreachable" in r.getMessage()
        and f"home_id={denied_home} " in r.getMessage() + " "
    ]
    assert len(failure_records) == 1
    msg = failure_records[0].getMessage()
    assert "BadRequestError" in msg
    assert failure_records[0].exc_info is None
    # Neither the denied IP nor any secret shows up in the logs.
    assert TEST_RPI_TOKEN not in caplog.text
    for record in caplog.records:
        if f"home_id={denied_home}" in record.getMessage():
            assert denied_ip not in record.getMessage()
