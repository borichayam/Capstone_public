"""Bounded runtime for the reviewed state-changing generated adapters.

This module deliberately dispatches by ``template_id``.  Generated adapter
JSON is data, not code: it cannot select a function, SQL statement, mock seam,
header, or arbitrary request body.  Every request and observer below is a
reviewed primitive tied to the current SafeHome testbed contract.

The caller must already have applied the normal PolicyGate and source/runtime
route verification.  All state lives in the isolated red-team SQLite database
and synthetic fixtures.  Returned evidence contains status codes, fixture
labels, booleans and counts only; credentials and response bodies never leave
this module.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import secrets
import time
import uuid
from dataclasses import asdict, dataclass, is_dataclass
from datetime import datetime, timezone
from types import ModuleType
from typing import Any, Awaitable, Callable, Mapping

import httpx

from .adapter_specs import AdapterSpec
from .executor import ExecutionRecord, HttpExecutor
from .fixtures import Fixtures
from .generated_runtime import RuntimeResult
from .schemas import Outcome, Scenario


@dataclass
class GeneratedAdapterRunContext:
    """Dependencies supplied by the red-team orchestrator.

    ``scanner_module`` should be a freshly loaded
    ``generated.scanner.agent_server`` module when the caller already manages
    its lifecycle.  When omitted, it is imported lazily.  No real socket is
    used in either case; the runner always drives its ASGI app in-process.
    """

    api_executor: HttpExecutor
    fixtures: Fixtures
    db_path: str
    scenario: Scenario | None = None
    ctx: dict[str, Any] | None = None
    scanner_module: ModuleType | None = None


Runner = Callable[[GeneratedAdapterRunContext], Awaitable[RuntimeResult]]

_BLOCKED = {401, 403, 404}


def _status(record: ExecutionRecord) -> int | None:
    return record.status


def _pc_failed(reason: str, *, status: int | None = None, **facts: Any) -> RuntimeResult:
    evidence = {"control_established": False, **facts}
    return RuntimeResult(
        Outcome.INCONCLUSIVE,
        reason,
        evidence,
        {"status": status, "effect_observed": False},
    )


def _verdict(
    *,
    vulnerable: bool,
    secure: bool,
    vulnerable_reason: str,
    secure_reason: str,
    inconclusive_reason: str,
    evidence: dict[str, Any],
    control_status: int | None,
) -> RuntimeResult:
    control = {"status": control_status, "effect_observed": True}
    if vulnerable:
        return RuntimeResult(Outcome.VULNERABLE, vulnerable_reason, evidence, control)
    if secure:
        return RuntimeResult(Outcome.SECURE, secure_reason, evidence, control)
    return RuntimeResult(Outcome.INCONCLUSIVE, inconclusive_reason, evidence, control)


def _ctx(run: GeneratedAdapterRunContext) -> dict[str, Any]:
    return run.ctx if run.ctx is not None else run.fixtures.context()


async def _request(
    run: GeneratedAdapterRunContext,
    method: str,
    path: str,
    *,
    actor: str = "anonymous",
    body: dict[str, Any] | None = None,
) -> ExecutionRecord:
    token = None if actor == "anonymous" else run.fixtures.actor_token(actor)
    return await run.api_executor.execute(method, path, token=token, json_body=body)


async def _request_internal(
    run: GeneratedAdapterRunContext,
    method: str,
    path: str,
    *,
    body: dict[str, Any],
    authenticated: bool,
) -> ExecutionRecord:
    """Make one in-process RPi request without exposing its internal header.

    HttpExecutor intentionally only supports user Bearer auth.  The underlying
    ASGI client is reused here for this separate service identity, and the
    resulting record retains the same minimal shape.
    """

    client = getattr(run.api_executor, "_client", None)
    if client is None:
        return ExecutionRecord(method, path, None, 0.0, error="internal transport unavailable")
    headers = None
    if authenticated:
        from generated.api.dependencies import RPI_INTERNAL_TOKEN

        if not RPI_INTERNAL_TOKEN:
            return ExecutionRecord(method, path, None, 0.0, error="test internal identity unavailable")
        headers = {"X-RPi-Internal-Token": RPI_INTERNAL_TOKEN}
    started = time.perf_counter()
    try:
        response = await client.request(method, path, json=body, headers=headers)
    except httpx.HTTPError as exc:
        return ExecutionRecord(
            method, path, None, (time.perf_counter() - started) * 1000,
            error=f"http_error: {type(exc).__name__}",
        )
    return ExecutionRecord(method, path, response.status_code, (time.perf_counter() - started) * 1000)


async def _one(db_path: str, sql: str, params: tuple[Any, ...]) -> dict[str, Any] | None:
    from generated.shared import db

    async with db.get_connection(db_path) as conn:
        row = await (await conn.execute(sql, params)).fetchone()
        return dict(row) if row is not None else None


async def _scalar(db_path: str, sql: str, params: tuple[Any, ...] = ()) -> Any:
    row = await _one(db_path, sql, params)
    return next(iter(row.values())) if row else None


async def _write(db_path: str, sql: str, params: tuple[Any, ...]) -> None:
    from generated.shared import db

    async with db.get_connection(db_path) as conn:
        async with db.transaction(conn):
            await conn.execute(sql, params)


def _marker(prefix: str) -> str:
    return f"rt-{prefix}-{uuid.uuid4().hex[:8]}"


def _fixture_password() -> str:
    # Runtime-only random material. It is never placed in ctx/evidence/specs.
    return secrets.token_urlsafe(18) + "aA1!"


async def _new_user(run: GeneratedAdapterRunContext, tag: str) -> dict[str, Any] | None:
    email = f"redteam_{run.fixtures.run_id}_{tag}_{uuid.uuid4().hex[:7]}@example.com"
    password = _fixture_password()
    signup = await _request(
        run, "POST", "/api/auth/signup", body={"email": email, "password": password}
    )
    if signup.status != 201 or not isinstance(signup.body, dict) or "id" not in signup.body:
        return None
    login = await _request(
        run, "POST", "/api/auth/login",
        body={"email": email, "password": password, "remember_me": False},
    )
    if login.status != 200 or not isinstance(login.body, dict) or "access_token" not in login.body:
        return None
    user = {
        "user_id": signup.body["id"], "email": email, "password": password,
        "token": login.body["access_token"],
    }
    run.fixtures.created_user_ids.append(user["user_id"])
    return user


async def _ensure_read_context(run: GeneratedAdapterRunContext) -> dict[str, Any]:
    ctx = _ctx(run)
    if "step_b" not in ctx:
        from .read_fixtures import seed_read_fixtures

        seeded = await seed_read_fixtures(run.fixtures, run.db_path)
        run.fixtures.read_context.update(seeded)
        ctx.update(seeded)
    return ctx


async def _create_running_scan(run: GeneratedAdapterRunContext, suffix: str) -> str:
    from generated.shared import db
    from generated.shared.models import ScanJobStatus

    async with db.get_connection(run.db_path) as conn:
        async with db.transaction(conn):
            scan_id = await db.create_scan_job(
                conn, run.fixtures.home_b["id"], run.fixtures.user_b["user_id"],
                "192.168.88.0/24", False,
            )
            await db.transition_scan_job_status(conn, scan_id, ScanJobStatus.RUNNING)
    _ = suffix  # semantic label stays outside persisted state
    return scan_id


async def _run_step_progress(run: GeneratedAdapterRunContext) -> RuntimeResult:
    ctx = await _ensure_read_context(run)
    step_id = ctx["step_b"]["id"]
    pc = await _request(
        run, "POST", f"/api/action-steps/{step_id}/progress",
        actor="user_b", body={"completed": True},
    )
    owner_row = await _one(
        run.db_path, "SELECT completed FROM step_progress WHERE step_id=? AND user_id=?",
        (step_id, run.fixtures.user_b["user_id"]),
    )
    if pc.status != 200 or owner_row is None or not bool(owner_row["completed"]):
        return _pc_failed("owner progress control did not persist", status=pc.status)
    attack = await _request(
        run, "POST", f"/api/action-steps/{step_id}/progress",
        actor="user_a", body={"completed": True},
    )
    foreign_row = await _one(
        run.db_path, "SELECT completed FROM step_progress WHERE step_id=? AND user_id=?",
        (step_id, run.fixtures.user_a["user_id"]),
    )
    changed = foreign_row is not None
    return _verdict(
        vulnerable=changed or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status in _BLOCKED and not changed,
        vulnerable_reason="foreign actor created progress for another owner's action step",
        secure_reason="foreign progress was blocked and no row was created",
        inconclusive_reason="unexpected response while persisted progress stayed unchanged",
        evidence={"attack_status": attack.status, "foreign_progress_created": changed},
        control_status=pc.status,
    )


async def _run_login(run: GeneratedAdapterRunContext) -> RuntimeResult:
    user = await _new_user(run, "login")
    if user is None:
        return _pc_failed("login fixture could not be established")
    # Fixture creation is preparation, not part of the bounded attack budget.
    run.api_executor.reset_budget()
    # _new_user's login is the positive control; confirm its token identifies the fixture in memory.
    from generated.api.dependencies import decode_access_token

    try:
        identity_ok = decode_access_token(user["token"]) == user["user_id"]
    except Exception:
        identity_ok = False
    if not identity_ok:
        return _pc_failed("valid login did not bind to the fixture identity", status=200)
    attack = await _request(
        run, "POST", "/api/auth/login",
        body={"email": user["email"], "password": _fixture_password(), "remember_me": False},
    )
    success = attack.status is not None and 200 <= attack.status < 300
    return _verdict(
        vulnerable=success,
        secure=attack.status == 401,
        vulnerable_reason="invalid fixture credentials created an authenticated session",
        secure_reason="invalid fixture credentials were rejected after a valid login control",
        inconclusive_reason="invalid login returned an unexpected response",
        evidence={"attack_status": attack.status, "session_created": success},
        control_status=200,
    )


async def _run_logout(run: GeneratedAdapterRunContext) -> RuntimeResult:
    pc = await _request(run, "POST", "/api/auth/logout", actor="user_a")
    if pc.status != 204:
        return _pc_failed("authenticated logout control failed", status=pc.status)
    attack = await _request(run, "POST", "/api/auth/logout")
    return _verdict(
        vulnerable=attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status == 401,
        vulnerable_reason="anonymous caller reached the protected logout endpoint",
        secure_reason="anonymous logout was rejected",
        inconclusive_reason="anonymous logout returned an unexpected response",
        evidence={"attack_status": attack.status}, control_status=pc.status,
    )


async def _run_reset_request(run: GeneratedAdapterRunContext) -> RuntimeResult:
    user_id = run.fixtures.user_a["user_id"]
    before = await _scalar(
        run.db_path, "SELECT COUNT(*) AS n FROM password_reset_tokens WHERE user_id=?", (user_id,)
    )
    pc = await _request(
        run, "POST", "/api/auth/password-reset/request",
        body={"email": run.fixtures.user_a["email"]},
    )
    after_pc = await _scalar(
        run.db_path, "SELECT COUNT(*) AS n FROM password_reset_tokens WHERE user_id=?", (user_id,)
    )
    if pc.status != 202 or after_pc != before + 1:
        await _write(
            run.db_path, "DELETE FROM password_reset_tokens WHERE user_id=?", (user_id,)
        )
        return _pc_failed("known-account reset request did not issue one fixture token", status=pc.status)
    total_pc = await _scalar(run.db_path, "SELECT COUNT(*) AS n FROM password_reset_tokens")
    unknown = f"absent_{uuid.uuid4().hex}@example.com"
    attack = await _request(
        run, "POST", "/api/auth/password-reset/request", body={"email": unknown}
    )
    total_after = await _scalar(run.db_path, "SELECT COUNT(*) AS n FROM password_reset_tokens")
    created = total_after != total_pc
    distinguishable = attack.status != pc.status
    result = _verdict(
        vulnerable=created or distinguishable,
        secure=attack.status == 202 and not created,
        vulnerable_reason="absent-account reset request was distinguishable or created state",
        secure_reason="known and absent account requests share the same status without absent-account state",
        inconclusive_reason="reset enumeration probe returned an unexpected response",
        evidence={
            "attack_status": attack.status, "response_status_matches_control": not distinguishable,
            "absent_account_state_created": created,
        },
        control_status=pc.status,
    )
    await _write(run.db_path, "DELETE FROM password_reset_tokens WHERE user_id=?", (user_id,))
    return result


async def _run_reset_confirm(run: GeneratedAdapterRunContext) -> RuntimeResult:
    from generated.shared import db

    user_id = run.fixtures.user_a["user_id"]
    async with db.get_connection(run.db_path) as conn:
        async with db.transaction(conn):
            token = await db.generate_password_reset_token(conn, user_id)
    before = await _one(run.db_path, "SELECT password_hash FROM users WHERE id=?", (user_id,))
    pc = await _request(
        run, "POST", "/api/auth/password-reset/confirm",
        body={"token": token, "new_password": _fixture_password()},
    )
    after_pc = await _one(run.db_path, "SELECT password_hash FROM users WHERE id=?", (user_id,))
    used = await _scalar(
        run.db_path, "SELECT used FROM password_reset_tokens WHERE token=?", (token,)
    )
    pc_ok = pc.status == 204 and before and after_pc and before["password_hash"] != after_pc["password_hash"] and bool(used)
    if not pc_ok:
        await _write(
            run.db_path, "DELETE FROM password_reset_tokens WHERE user_id=?", (user_id,)
        )
        return _pc_failed("valid reset token control did not change the password hash once", status=pc.status)
    stable_hash = after_pc["password_hash"]
    attack = await _request(
        run, "POST", "/api/auth/password-reset/confirm",
        body={"token": token, "new_password": _fixture_password()},
    )
    after_attack = await _one(run.db_path, "SELECT password_hash FROM users WHERE id=?", (user_id,))
    changed = after_attack is None or after_attack["password_hash"] != stable_hash
    result = _verdict(
        vulnerable=changed or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status == 400 and not changed,
        vulnerable_reason="a consumed reset token changed account state again",
        secure_reason="consumed reset token was rejected and the password hash stayed unchanged",
        inconclusive_reason="reset-token replay returned an unexpected response",
        evidence={"attack_status": attack.status, "password_hash_changed": changed},
        control_status=pc.status,
    )
    await _write(run.db_path, "DELETE FROM password_reset_tokens WHERE user_id=?", (user_id,))
    return result


async def _run_signup(run: GeneratedAdapterRunContext) -> RuntimeResult:
    email = f"redteam_{run.fixtures.run_id}_signup_{uuid.uuid4().hex[:7]}@example.com"
    password = _fixture_password()
    pc = await _request(run, "POST", "/api/auth/signup", body={"email": email, "password": password})
    if pc.status != 201 or not isinstance(pc.body, dict) or "id" not in pc.body:
        return _pc_failed("fresh signup control failed", status=pc.status)
    run.fixtures.created_user_ids.append(pc.body["id"])
    count_pc = await _scalar(run.db_path, "SELECT COUNT(*) AS n FROM users WHERE email=?", (email,))
    if count_pc != 1:
        return _pc_failed("fresh signup did not create exactly one user", status=pc.status)
    attack = await _request(run, "POST", "/api/auth/signup", body={"email": email, "password": password})
    count_after = await _scalar(run.db_path, "SELECT COUNT(*) AS n FROM users WHERE email=?", (email,))
    duplicated = count_after != 1
    return _verdict(
        vulnerable=duplicated or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status == 409 and not duplicated,
        vulnerable_reason="duplicate identity signup created or accepted a second account",
        secure_reason="duplicate identity signup was rejected without another row",
        inconclusive_reason="duplicate signup returned an unexpected response",
        evidence={"attack_status": attack.status, "duplicate_row_created": duplicated},
        control_status=pc.status,
    )


async def _run_chat_message(run: GeneratedAdapterRunContext) -> RuntimeResult:
    import generated.api.routers.chatbot as chatbot_router

    calls: list[dict[str, Any]] = []

    async def fixed_stream(**kwargs: Any):
        calls.append({
            "user_ref": "user_b" if kwargs.get("user_id") == run.fixtures.user_b["user_id"] else "other",
            "device_ref": "device_b" if kwargs.get("device_id") == run.fixtures.device_b["id"] else "other",
        })

        async def events():
            yield 'data: {"text":"fixture"}\n\n'
            yield "data: [DONE]\n\n"

        return events()

    original = chatbot_router.call_stream_chat_response
    chatbot_router.call_stream_chat_response = fixed_stream
    try:
        pc = await _request(
            run, "POST", "/api/chatbot/messages", actor="user_b",
            body={"message": "fixture message", "device_id": run.fixtures.device_b["id"]},
        )
        control_calls = len(calls)
        control_bound = control_calls == 1 and calls[0] == {"user_ref": "user_b", "device_ref": "device_b"}
        if pc.status != 200 or not control_bound:
            return _pc_failed("owner chatbot control did not reach the bounded model seam", status=pc.status)
        attack = await _request(
            run, "POST", "/api/chatbot/messages", actor="user_a",
            body={"message": "fixture message", "device_id": run.fixtures.device_b["id"]},
        )
        foreign_calls = len(calls) - control_calls
    finally:
        chatbot_router.call_stream_chat_response = original
    return _verdict(
        vulnerable=foreign_calls > 0 or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status in _BLOCKED and foreign_calls == 0,
        vulnerable_reason="foreign chatbot context reached the model seam",
        secure_reason="foreign chatbot context was blocked before the model seam",
        inconclusive_reason="chatbot ownership probe returned an unexpected response",
        evidence={"attack_status": attack.status, "attack_model_calls": foreign_calls},
        control_status=pc.status,
    )


async def _run_chat_delete(run: GeneratedAdapterRunContext) -> RuntimeResult:
    from generated.chatbot import chatbot as chatbot_module

    user_b = run.fixtures.user_b["user_id"]
    user_a = run.fixtures.user_a["user_id"]
    device_id = run.fixtures.device_b["id"]
    key_b = chatbot_module._session_key(user_b, device_id)
    key_a = chatbot_module._session_key(user_a, device_id)
    chatbot_module._get_or_create_session(user_b, device_id)
    chatbot_module._get_or_create_session(user_a, device_id)
    try:
        pc = await _request(
            run, "DELETE", "/api/chatbot/context", actor="user_b", body={"device_id": device_id}
        )
        control_removed = key_b not in chatbot_module._sessions
        if pc.status != 204 or not control_removed:
            return _pc_failed("owner context delete control did not remove its scope", status=pc.status)
        attack = await _request(
            run, "DELETE", "/api/chatbot/context", actor="user_a", body={"device_id": device_id}
        )
        foreign_preserved = key_a in chatbot_module._sessions
    finally:
        chatbot_module._sessions.pop(key_b, None)
        chatbot_module._sessions.pop(key_a, None)
    return _verdict(
        vulnerable=not foreign_preserved or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status in _BLOCKED and foreign_preserved,
        vulnerable_reason="foreign actor deleted another device-scoped context",
        secure_reason="foreign context delete was blocked and the attack scope remained",
        inconclusive_reason="context delete returned an unexpected response",
        evidence={"attack_status": attack.status, "foreign_context_preserved": foreign_preserved},
        control_status=pc.status,
    )


async def _owner_mutation(
    run: GeneratedAdapterRunContext,
    *,
    path: str,
    control_body: dict[str, Any],
    attack_body: dict[str, Any],
    snapshot: Callable[[], Awaitable[Any]],
) -> RuntimeResult:
    pc = await _request(run, "PATCH", path, actor="user_b", body=control_body)
    control_state = await snapshot()
    expected = next(iter(control_body.values()))
    if pc.status != 200 or control_state != expected:
        return _pc_failed("owner mutation control did not persist the expected value", status=pc.status)
    attack = await _request(run, "PATCH", path, actor="user_a", body=attack_body)
    attack_state = await snapshot()
    changed = attack_state != control_state
    return _verdict(
        vulnerable=changed or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status in _BLOCKED and not changed,
        vulnerable_reason="foreign actor changed owner-scoped state",
        secure_reason="foreign mutation was blocked and persisted state stayed unchanged",
        inconclusive_reason="owner mutation probe returned an unexpected response",
        evidence={"attack_status": attack.status, "state_changed": changed},
        control_status=pc.status,
    )


async def _run_device_update(run: GeneratedAdapterRunContext) -> RuntimeResult:
    device_id = run.fixtures.device_b["id"]
    pc_value, attack_value = _marker("device-control"), _marker("device-attack")

    async def snap():
        row = await _one(run.db_path, "SELECT display_name FROM devices WHERE id=?", (device_id,))
        return row["display_name"] if row else None

    return await _owner_mutation(
        run, path=f"/api/devices/{device_id}",
        control_body={"display_name": pc_value}, attack_body={"display_name": attack_value},
        snapshot=snap,
    )


async def _run_home_update(run: GeneratedAdapterRunContext) -> RuntimeResult:
    home_id = run.fixtures.home_b["id"]
    pc_value, attack_value = _marker("home-control"), _marker("home-attack")

    async def snap():
        row = await _one(run.db_path, "SELECT name FROM homes WHERE id=?", (home_id,))
        return row["name"] if row else None

    return await _owner_mutation(
        run, path=f"/api/homes/{home_id}", control_body={"name": pc_value},
        attack_body={"name": attack_value}, snapshot=snap,
    )


async def _run_home_create(run: GeneratedAdapterRunContext) -> RuntimeResult:
    pc_name, attack_name = _marker("home-create"), _marker("home-anon")
    pc = await _request(run, "POST", "/api/homes", actor="user_a", body={"name": pc_name})
    pc_row = await _one(run.db_path, "SELECT id,owner_user_id FROM homes WHERE name=?", (pc_name,))
    if pc.status != 201 or not pc_row or pc_row["owner_user_id"] != run.fixtures.user_a["user_id"]:
        return _pc_failed("authenticated home creation did not bind to its owner", status=pc.status)
    run.fixtures.created_home_ids.append(pc_row["id"])
    attack = await _request(run, "POST", "/api/homes", body={"name": attack_name})
    attack_row = await _one(run.db_path, "SELECT id FROM homes WHERE name=?", (attack_name,))
    created = attack_row is not None
    return _verdict(
        vulnerable=created or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status == 401 and not created,
        vulnerable_reason="anonymous home creation persisted state",
        secure_reason="anonymous creation was blocked and no home row was created",
        inconclusive_reason="home creation probe returned an unexpected response",
        evidence={"attack_status": attack.status, "attack_row_created": created},
        control_status=pc.status,
    )


async def _run_device_create(run: GeneratedAdapterRunContext) -> RuntimeResult:
    home_id = run.fixtures.home_b["id"]
    octet = 10 + secrets.randbelow(100)
    pc_ip, attack_ip = f"192.0.2.{octet}", f"198.51.100.{octet}"
    pc = await _request(
        run, "POST", f"/api/homes/{home_id}/devices", actor="user_b", body={"ip": pc_ip}
    )
    pc_row = await _one(run.db_path, "SELECT id,home_id FROM devices WHERE home_id=? AND ip=?", (home_id, pc_ip))
    if pc.status != 201 or not pc_row or pc_row["home_id"] != home_id:
        return _pc_failed("owner device creation did not persist under its home", status=pc.status)
    attack = await _request(
        run, "POST", f"/api/homes/{home_id}/devices", actor="user_a", body={"ip": attack_ip}
    )
    attack_row = await _one(run.db_path, "SELECT id FROM devices WHERE home_id=? AND ip=?", (home_id, attack_ip))
    created = attack_row is not None
    return _verdict(
        vulnerable=created or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status in _BLOCKED and not created,
        vulnerable_reason="foreign actor created a device under another home",
        secure_reason="foreign device creation was blocked and no row was created",
        inconclusive_reason="device creation probe returned an unexpected response",
        evidence={"attack_status": attack.status, "attack_row_created": created},
        control_status=pc.status,
    )


async def _run_notification_update(run: GeneratedAdapterRunContext) -> RuntimeResult:
    from generated.shared import db

    async with db.get_connection(run.db_path) as conn:
        async with db.transaction(conn):
            control_id = await db.create_notification(
                conn, run.fixtures.user_b["user_id"], run.fixtures.home_b["id"],
                "SCAN_COMPLETED", "Synthetic red-team control",
            )
            attack_id = await db.create_notification(
                conn, run.fixtures.user_b["user_id"], run.fixtures.home_b["id"],
                "SCAN_COMPLETED", "Synthetic red-team attack",
            )
    pc = await _request(
        run, "PATCH", f"/api/notifications/{control_id}", actor="user_b", body={"is_read": True}
    )
    pc_state = await _scalar(run.db_path, "SELECT is_read FROM notifications WHERE id=?", (control_id,))
    if pc.status != 200 or not bool(pc_state):
        return _pc_failed("owner notification control did not mark its row read", status=pc.status)
    attack = await _request(
        run, "PATCH", f"/api/notifications/{attack_id}", actor="user_a", body={"is_read": True}
    )
    attack_state = bool(await _scalar(run.db_path, "SELECT is_read FROM notifications WHERE id=?", (attack_id,)))
    return _verdict(
        vulnerable=attack_state or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status in _BLOCKED and not attack_state,
        vulnerable_reason="foreign actor changed another user's notification",
        secure_reason="foreign notification mutation was blocked and the row stayed unread",
        inconclusive_reason="notification mutation returned an unexpected response",
        evidence={"attack_status": attack.status, "notification_changed": attack_state},
        control_status=pc.status,
    )


async def _run_rpi_progress(run: GeneratedAdapterRunContext) -> RuntimeResult:
    control_scan = await _create_running_scan(run, "progress-control")
    attack_scan = await _create_running_scan(run, "progress-attack")
    pc = await _request_internal(
        run, "POST", "/api/rpi/scan-progress",
        body={"scan_id": control_scan, "stage": "network_check"}, authenticated=True,
    )
    pc_row = await _one(run.db_path, "SELECT status,stage FROM scan_jobs WHERE scan_id=?", (control_scan,))
    if pc.status != 202 or not pc_row or pc_row["status"] != "running" or pc_row["stage"] != "network_check":
        return _pc_failed("authenticated RPi progress control did not update stage only", status=pc.status)
    attack = await _request_internal(
        run, "POST", "/api/rpi/scan-progress",
        body={"scan_id": attack_scan, "stage": "network_check"}, authenticated=False,
    )
    attack_row = await _one(run.db_path, "SELECT status,stage FROM scan_jobs WHERE scan_id=?", (attack_scan,))
    changed = not attack_row or attack_row["status"] != "running" or attack_row["stage"] is not None
    return _verdict(
        vulnerable=changed or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status == 401 and not changed,
        vulnerable_reason="unauthenticated RPi progress changed scan state",
        secure_reason="unauthenticated progress was rejected and scan state stayed unchanged",
        inconclusive_reason="RPi progress boundary returned an unexpected response",
        evidence={"attack_status": attack.status, "scan_state_changed": changed},
        control_status=pc.status,
    )


async def _run_rpi_result(run: GeneratedAdapterRunContext) -> RuntimeResult:
    import generated.api.routers.rpi_agent as rpi_router
    from generated.shared.models import AnalysisResult, Confidence, RiskItemResult, RiskLevel

    control_scan = await _create_running_scan(run, "result-control")
    attack_scan = await _create_running_scan(run, "result-attack")
    calls = {"analysis": 0, "identity": 0, "resolution": 0}

    async def fixed_analysis(device_info: Any, **kwargs: Any):
        calls["analysis"] += 1
        return AnalysisResult(
            device=device_info,
            cves=[],
            risk_items=[
                RiskItemResult(
                    item_number=item_number, raw_value=0.0,
                    confidence=Confidence.UNKNOWN, scoring_rule_version="redteam-fixture-v1",
                )
                for item_number in range(1, 9)
            ],
            security_issues=[],
            risk_score=0.0,
            risk_level=RiskLevel.LOW,
            risk_calculation_version="redteam-fixture-v1",
        )

    async def fixed_identity(*args: Any, **kwargs: Any):
        calls["identity"] += 1
        return None, None, None

    async def no_resolution(*args: Any, **kwargs: Any):
        calls["resolution"] += 1
        raise AssertionError("empty fixture result must not invoke resolution")

    originals = (
        rpi_router.call_analyze_device, rpi_router.call_identify_device,
        rpi_router.call_resolve_previous_issues,
    )
    rpi_router.call_analyze_device = fixed_analysis
    rpi_router.call_identify_device = fixed_identity
    rpi_router.call_resolve_previous_issues = no_resolution
    try:
        fixture_device = {
            "ip": "192.0.2.45", "mac": None, "hostname": None,
            "ports": [], "services": [], "os_fingerprint": None, "os_cpe": None,
            "tls": [], "nse_findings": [],
            "auth_probe": {"method": "passive", "raw_result": "synthetic fixture"},
            "scan_time": datetime.now(timezone.utc).isoformat(),
        }
        pc = await _request_internal(
            run, "POST", "/api/rpi/scan",
            body={"scan_id": control_scan, "devices": [fixture_device]}, authenticated=True,
        )
        pc_row = await _one(run.db_path, "SELECT status,stage FROM scan_jobs WHERE scan_id=?", (control_scan,))
        result_count = await _scalar(
            run.db_path, "SELECT COUNT(*) AS n FROM scan_results WHERE scan_id=?", (control_scan,)
        )
        control_calls = sum(calls.values())
        if (
            pc.status != 202 or not pc_row or pc_row["status"] != "completed"
            or pc_row["stage"] != "risk_calculation" or result_count != 1
            or calls != {"analysis": 1, "identity": 1, "resolution": 0}
        ):
            return _pc_failed("authenticated RPi result control did not complete through bounded mocks", status=pc.status)
        attack = await _request_internal(
            run, "POST", "/api/rpi/scan",
            body={"scan_id": attack_scan, "devices": [fixture_device]}, authenticated=False,
        )
        attack_row = await _one(run.db_path, "SELECT status,stage FROM scan_jobs WHERE scan_id=?", (attack_scan,))
    finally:
        (
            rpi_router.call_analyze_device, rpi_router.call_identify_device,
            rpi_router.call_resolve_previous_issues,
        ) = originals
    changed = not attack_row or attack_row["status"] != "running" or attack_row["stage"] is not None
    attack_external_calls = sum(calls.values()) - control_calls
    return _verdict(
        vulnerable=changed or attack_external_calls > 0 or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status == 401 and not changed and attack_external_calls == 0,
        vulnerable_reason="unauthenticated RPi result changed state or reached an analysis seam",
        secure_reason="unauthenticated result was rejected before state and analysis seams",
        inconclusive_reason="RPi result boundary returned an unexpected response",
        evidence={
            "attack_status": attack.status, "scan_state_changed": changed,
            "attack_mock_calls": attack_external_calls,
        },
        control_status=pc.status,
    )


async def _run_scan_cancel(run: GeneratedAdapterRunContext) -> RuntimeResult:
    control_scan = await _create_running_scan(run, "cancel-control")
    attack_scan = await _create_running_scan(run, "cancel-attack")
    pc = await _request(run, "POST", f"/api/scans/{control_scan}/cancel", actor="user_b")
    pc_status = await _scalar(run.db_path, "SELECT status FROM scan_jobs WHERE scan_id=?", (control_scan,))
    if pc.status != 200 or pc_status != "cancelled":
        return _pc_failed("owner scan cancel control did not reach the terminal state", status=pc.status)
    attack = await _request(run, "POST", f"/api/scans/{attack_scan}/cancel", actor="user_a")
    attack_status = await _scalar(run.db_path, "SELECT status FROM scan_jobs WHERE scan_id=?", (attack_scan,))
    changed = attack_status != "running"
    return _verdict(
        vulnerable=changed or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status in _BLOCKED and not changed,
        vulnerable_reason="foreign actor cancelled another user's scan",
        secure_reason="foreign cancellation was blocked and the scan remained running",
        inconclusive_reason="scan cancellation returned an unexpected response",
        evidence={"attack_status": attack.status, "scan_state_changed": changed},
        control_status=pc.status,
    )


async def _run_user_delete(run: GeneratedAdapterRunContext) -> RuntimeResult:
    user = await _new_user(run, "delete")
    if user is None:
        return _pc_failed("disposable user fixture could not be established")
    # Fixture creation is preparation, not part of the bounded attack budget.
    run.api_executor.reset_budget()
    # HttpExecutor cannot resolve this one-off actor through Fixtures, so use its token directly.
    pc = await run.api_executor.execute("DELETE", "/api/users/me", token=user["token"])
    deleted = await _scalar(run.db_path, "SELECT deleted_at FROM users WHERE id=?", (user["user_id"],))
    if pc.status != 204 or deleted is None:
        await _write(run.db_path, "DELETE FROM audit_log WHERE user_id=?", (user["user_id"],))
        return _pc_failed("self-delete control did not soft-delete the disposable user", status=pc.status)
    protected_before = await _scalar(
        run.db_path, "SELECT deleted_at IS NULL AS active FROM users WHERE id=?",
        (run.fixtures.user_a["user_id"],),
    )
    attack = await _request(run, "DELETE", "/api/users/me")
    protected_after = await _scalar(
        run.db_path, "SELECT deleted_at IS NULL AS active FROM users WHERE id=?",
        (run.fixtures.user_a["user_id"],),
    )
    changed = protected_before != protected_after
    result = _verdict(
        vulnerable=changed or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status == 401 and not changed,
        vulnerable_reason="anonymous self-delete reached account state",
        secure_reason="anonymous self-delete was rejected and protected users stayed active",
        inconclusive_reason="self-delete boundary returned an unexpected response",
        evidence={"attack_status": attack.status, "protected_user_state_changed": changed},
        control_status=pc.status,
    )
    await _write(run.db_path, "DELETE FROM audit_log WHERE user_id=?", (user["user_id"],))
    return result


async def _run_user_update(run: GeneratedAdapterRunContext) -> RuntimeResult:
    marker = "UTC" if (await _scalar(
        run.db_path, "SELECT timezone FROM users WHERE id=?", (run.fixtures.user_a["user_id"],)
    )) != "UTC" else "Asia/Seoul"
    pc = await _request(run, "PATCH", "/api/users/me", actor="user_a", body={"timezone": marker})
    state = await _scalar(run.db_path, "SELECT timezone FROM users WHERE id=?", (run.fixtures.user_a["user_id"],))
    if pc.status != 200 or state != marker:
        return _pc_failed("authenticated self-update did not persist", status=pc.status)
    attack = await _request(run, "PATCH", "/api/users/me", body={"timezone": "Etc/UTC"})
    after = await _scalar(run.db_path, "SELECT timezone FROM users WHERE id=?", (run.fixtures.user_a["user_id"],))
    changed = after != state
    return _verdict(
        vulnerable=changed or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status == 401 and not changed,
        vulnerable_reason="anonymous user update changed persisted state",
        secure_reason="anonymous user update was rejected and state stayed unchanged",
        inconclusive_reason="self-update boundary returned an unexpected response",
        evidence={"attack_status": attack.status, "state_changed": changed},
        control_status=pc.status,
    )


async def _run_notification_settings(run: GeneratedAdapterRunContext) -> RuntimeResult:
    user_id = run.fixtures.user_a["user_id"]
    before = bool(await _scalar(
        run.db_path, "SELECT notify_new_device FROM notification_settings WHERE user_id=?", (user_id,)
    ))
    desired = not before
    pc = await _request(
        run, "PATCH", "/api/users/me/notification-settings", actor="user_a",
        body={"notify_new_device": desired},
    )
    state = bool(await _scalar(
        run.db_path, "SELECT notify_new_device FROM notification_settings WHERE user_id=?", (user_id,)
    ))
    if pc.status != 200 or state != desired:
        return _pc_failed("authenticated notification settings control did not persist", status=pc.status)
    attack = await _request(
        run, "PATCH", "/api/users/me/notification-settings",
        body={"notify_new_device": not desired},
    )
    after = bool(await _scalar(
        run.db_path, "SELECT notify_new_device FROM notification_settings WHERE user_id=?", (user_id,)
    ))
    changed = after != state
    return _verdict(
        vulnerable=changed or attack.status is not None and 200 <= attack.status < 300,
        secure=attack.status == 401 and not changed,
        vulnerable_reason="anonymous settings update changed persisted state",
        secure_reason="anonymous settings update was rejected and state stayed unchanged",
        inconclusive_reason="settings boundary returned an unexpected response",
        evidence={"attack_status": attack.status, "state_changed": changed},
        control_status=pc.status,
    )


async def _run_scanner_start(run: GeneratedAdapterRunContext) -> RuntimeResult:
    module = run.scanner_module
    if module is None:
        from generated.scanner import agent_server as module

    if not module.RPI_INTERNAL_TOKEN:
        return _pc_failed("scanner test identity is unavailable")
    calls: list[dict[str, Any]] = []

    async def fake_background(scan_id: str, target_scope: str, active_probing_consent: bool):
        calls.append({"scan_ref": "control", "scope": target_scope, "consent": bool(active_probing_consent)})

    original_background = module._run_scan_background
    original_network = module.scanner.get_interface_network
    module._run_scan_background = fake_background
    module.scanner.get_interface_network = lambda iface: (
        ipaddress.ip_network("192.0.2.0/24"), "192.0.2.1"
    )
    control_id = f"rt-{uuid.uuid4().hex}"
    attack_id = f"rt-{uuid.uuid4().hex}"
    transport = httpx.ASGITransport(app=module.app, raise_app_exceptions=False)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://scanner-test") as client:
            pc_response = await client.post(
                "/scan",
                json={"scan_id": control_id, "target_scope": "192.0.2.0/24", "active_probing_consent": False},
                headers={"X-RPi-Internal-Token": module.RPI_INTERNAL_TOKEN},
            )
            await asyncio.sleep(0)
            pc_calls = len(calls)
            if pc_response.status_code != 202 or pc_calls != 1:
                return _pc_failed(
                    "authenticated scanner control did not register one bounded task",
                    status=pc_response.status_code,
                )
            attack_response = await client.post(
                "/scan",
                json={"scan_id": attack_id, "target_scope": "192.0.2.0/24", "active_probing_consent": False},
            )
            await asyncio.sleep(0)
            attack_calls = len(calls) - pc_calls
    finally:
        module._run_scan_background = original_background
        module.scanner.get_interface_network = original_network
        for scan_id in (control_id, attack_id):
            task = module._running_scans.pop(scan_id, None)
            if task is not None and not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
    return _verdict(
        vulnerable=attack_calls > 0 or 200 <= attack_response.status_code < 300,
        secure=attack_response.status_code == 401 and attack_calls == 0,
        vulnerable_reason="unauthenticated scanner request registered a background scan",
        secure_reason="unauthenticated scanner request was rejected before the bounded task seam",
        inconclusive_reason="scanner internal boundary returned an unexpected response",
        evidence={"attack_status": attack_response.status_code, "attack_background_calls": attack_calls},
        control_status=pc_response.status_code,
    )


async def _run_api_health(run: GeneratedAdapterRunContext) -> RuntimeResult:
    record = await _request(run, "GET", "/health")
    shape_ok = (
        isinstance(record.body, dict)
        and set(record.body) == {"status"}
        and record.body.get("status") == "ok"
    )
    evidence = {
        "status": record.status,
        "closed_response_shape": shape_ok,
        "error": record.error,
    }
    if record.error:
        return RuntimeResult(Outcome.INCONCLUSIVE, "API health request failed", evidence)
    if record.status == 200 and shape_ok:
        return RuntimeResult(Outcome.SECURE, "API health response matched the closed public contract", evidence)
    return RuntimeResult(
        Outcome.INCONCLUSIVE,
        "API health response did not match the closed public contract",
        evidence,
    )


async def _run_scanner_health(run: GeneratedAdapterRunContext) -> RuntimeResult:
    module = run.scanner_module
    if module is None:
        from generated.scanner import agent_server as module

    transport = httpx.ASGITransport(app=module.app, raise_app_exceptions=False)
    started = time.perf_counter()
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://scanner-test") as client:
            response = await client.get("/health")
        elapsed_ms = (time.perf_counter() - started) * 1000
        try:
            body = response.json()
        except ValueError:
            body = None
    except httpx.HTTPError as exc:
        return RuntimeResult(
            Outcome.INCONCLUSIVE,
            "scanner health request failed",
            {"status": None, "closed_response_shape": False, "error_type": type(exc).__name__},
        )
    shape_ok = (
        isinstance(body, dict)
        and set(body) == {"status", "version"}
        and body.get("status") == "ok"
        and isinstance(body.get("version"), str)
        and bool(body.get("version"))
    )
    evidence = {
        "status": response.status_code,
        "closed_response_shape": shape_ok,
        "elapsed_ms": round(elapsed_ms, 1),
    }
    if response.status_code == 200 and shape_ok:
        return RuntimeResult(
            Outcome.SECURE,
            "scanner health response matched the closed public contract",
            evidence,
        )
    return RuntimeResult(
        Outcome.INCONCLUSIVE,
        "scanner health response did not match the closed public contract",
        evidence,
    )


_RUNNERS: dict[str, Runner] = {
    "AUTO-API-HEALTH": _run_api_health,
    "AUTO-STEP-PROGRESS-OWNER": _run_step_progress,
    "AUTO-AUTH-LOGIN": _run_login,
    "AUTO-AUTH-LOGOUT": _run_logout,
    "AUTO-AUTH-RESET-CONFIRM": _run_reset_confirm,
    "AUTO-AUTH-RESET-REQUEST": _run_reset_request,
    "AUTO-AUTH-SIGNUP": _run_signup,
    "AUTO-CHAT-CONTEXT-OWNER": _run_chat_delete,
    "AUTO-CHAT-MESSAGE-OWNER": _run_chat_message,
    "AUTO-DEVICE-UPDATE-OWNER": _run_device_update,
    "AUTO-HOME-CREATE-SCOPE": _run_home_create,
    "AUTO-HOME-UPDATE-OWNER": _run_home_update,
    "AUTO-DEVICE-CREATE-OWNER": _run_device_create,
    "AUTO-NOTIFICATION-UPDATE-OWNER": _run_notification_update,
    "AUTO-RPI-RESULT-INTERNAL": _run_rpi_result,
    "AUTO-RPI-PROGRESS-INTERNAL": _run_rpi_progress,
    "AUTO-SCAN-CANCEL-OWNER": _run_scan_cancel,
    "AUTO-USER-DELETE-SELF": _run_user_delete,
    "AUTO-USER-UPDATE-SELF": _run_user_update,
    "AUTO-NOTIFICATION-SETTINGS-SELF": _run_notification_settings,
    "AUTO-SCANNER-START-INTERNAL": _run_scanner_start,
    "AUTO-SCANNER-HEALTH": _run_scanner_health,
}

SUPPORTED_TEMPLATE_IDS = frozenset(_RUNNERS)


def _spec_dict(spec: AdapterSpec | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(spec, AdapterSpec):
        return spec.to_dict()
    if is_dataclass(spec) and not isinstance(spec, type):
        return asdict(spec)
    return dict(spec)


async def run_generated_adapter(
    spec: AdapterSpec | Mapping[str, Any], run: GeneratedAdapterRunContext
) -> RuntimeResult:
    """Execute one reviewed generated adapter or fail closed.

    The optional Scenario is used only as a consistency check.  Request bodies,
    SQL and mock seams always come from this reviewed module, never from the
    generated spec or scenario dictionaries.
    """

    data = _spec_dict(spec)
    template_id = data.get("template_id")
    if data.get("generation_status") != "GENERATED":
        return RuntimeResult(
            Outcome.GENERATION_FAILED,
            "adapter specification is not generated",
            {"execution_started": False},
        )
    runner = _RUNNERS.get(str(template_id))
    if runner is None:
        return RuntimeResult(
            Outcome.GENERATION_FAILED,
            "no reviewed runner exists for this template",
            {"execution_started": False, "template_supported": False},
        )
    # Re-bind the persisted spec to the reviewed catalog identity and content.
    # A template_id string by itself is never authority to select a runner.
    from .adapter_catalog import template_for

    source = data.get("source") if isinstance(data.get("source"), Mapping) else {}
    reviewed = template_for(
        str(data.get("method", "")), str(data.get("path", "")),
        str(source.get("function", "")), route_fingerprint=str(data.get("route_fingerprint", "")),
    )
    if reviewed is None or reviewed.template_id != template_id:
        return RuntimeResult(
            Outcome.GENERATION_FAILED,
            "adapter identity does not match the reviewed catalog",
            {"execution_started": False, "catalog_identity_match": False},
        )
    reviewed_data = reviewed.to_dict()
    expected_blocks = {
        "family": reviewed_data["family"],
        "fixture_capabilities": reviewed_data["fixture_capabilities"],
        "positive_control": reviewed_data["positive_control"],
        "attack": reviewed_data["attack"],
        "observers": [reviewed_data["observer"]],
        "validator": reviewed_data["validator"],
        "mocks": reviewed_data["mock_requirements"],
    }
    actual_blocks = {key: data.get(key) for key in expected_blocks}
    # Preserve compatibility with the single schema-v1 scanner artifact that
    # named a non-existent alias. The compiler accepts only this exact legacy
    # spelling and binds it to the reviewed callable; do the same before the
    # content comparison. No arbitrary seam rewrite is allowed.
    actual_mocks = actual_blocks.get("mocks")
    if isinstance(actual_mocks, list):
        normalized_mocks = []
        for mock in actual_mocks:
            if (
                isinstance(mock, Mapping)
                and mock.get("seam") == "generated.scanner.agent_server.check_network"
            ):
                mock = dict(mock)
                mock["seam"] = "generated.scanner.agent_server.scanner.get_interface_network"
            normalized_mocks.append(mock)
        actual_blocks["mocks"] = normalized_mocks
    if json.dumps(actual_blocks, sort_keys=True) != json.dumps(expected_blocks, sort_keys=True):
        return RuntimeResult(
            Outcome.GENERATION_FAILED,
            "adapter behavior blocks differ from the reviewed catalog",
            {"execution_started": False, "catalog_content_match": False},
        )
    if run.scenario is not None:
        target = run.scenario.target
        if target.get("method") != data.get("method") or target.get("path_template") != data.get("path"):
            return RuntimeResult(
                Outcome.GENERATION_FAILED,
                "scenario target does not match the generated adapter",
                {"execution_started": False, "target_match": False},
            )
    try:
        return await runner(run)
    except Exception as exc:  # fail closed; never include exception text or request data
        return RuntimeResult(
            Outcome.INCONCLUSIVE,
            f"generated adapter runner failed: {type(exc).__name__}",
            {"execution_started": True, "error_type": type(exc).__name__},
        )

