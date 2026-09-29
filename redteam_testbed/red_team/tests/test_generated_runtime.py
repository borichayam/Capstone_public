from __future__ import annotations

import httpx
import pytest

from red_team.config import Limits
from red_team.executor import HttpExecutor
from red_team.generated_runtime import (
    DEFERRED,
    READY,
    compile_generated_adapter,
    execute_generated_adapter,
)
from red_team.schemas import Outcome
from red_team.adapter_generator import generate_adapter_spec


def health_spec(**updates):
    spec = {
        "candidate_id": "RTC-HEALTH",
        "family": "public_health",
        "target": {"method": "GET", "path_template": "/health"},
        "expected_response": {"status": 200, "json": {"status": "ok"}},
    }
    spec.update(updates)
    return spec


def auth_spec(**updates):
    spec = {
        "candidate_id": "RTC-ME",
        "family": "anonymous_auth_barrier",
        "target": {"method": "GET", "path_template": "/api/users/me"},
        "allowed_statuses": [401],
    }
    spec.update(updates)
    return spec


def executor(handler, *, budget=3):
    client = httpx.AsyncClient(
        transport=httpx.MockTransport(handler), base_url="http://testserver"
    )
    return client, HttpExecutor(client, Limits(max_requests_per_scenario=budget))


def test_public_health_requires_explicit_response_contract():
    compiled = compile_generated_adapter(health_spec(expected_response={"status": 200}))
    assert compiled.status == DEFERRED
    assert "explicit" in compiled.reason


def test_compiles_persisted_health_adapter_spec_dataclass():
    generated = generate_adapter_spec({
        "candidate_id": "RTC-API-HEALTH",
        "method": "GET",
        "path": "/health",
        "route_fingerprint": "route-fingerprint",
        "status": "APPROVED_PENDING_ADAPTER",
        "source": {
            "file": "api/main.py",
            "line": 1,
            "function": "generated.api.main.health",
            "inputs": [],
            "sinks": [],
            "boundaries": [],
        },
    }, "source-fingerprint")
    compiled = compile_generated_adapter(generated)
    assert generated.family == "public_metadata"
    assert compiled.status == READY
    assert compiled.response_contract["exact_fields"] == {"status": "ok"}


@pytest.mark.asyncio
async def test_public_health_matches_exact_allowlisted_keys_and_values():
    compiled = compile_generated_adapter(health_spec())
    assert compiled.status == READY
    assert compiled.scenario.validator == "generated_public_health"

    async def handler(request):
        return httpx.Response(200, json={"status": "ok"})

    client, http = executor(handler)
    async with client:
        result = await execute_generated_adapter(compiled, http)
    assert result.outcome == Outcome.SECURE
    assert result.evidence["expected_fields_match"] is True
    assert "status" not in result.evidence.values()


@pytest.mark.asyncio
async def test_public_health_rejects_unlisted_response_fields():
    compiled = compile_generated_adapter(health_spec())

    async def handler(request):
        return httpx.Response(200, json={"status": "ok", "build": "not-recorded"})

    client, http = executor(handler)
    async with client:
        result = await execute_generated_adapter(compiled, http)
    assert result.outcome == Outcome.INCONCLUSIVE
    assert result.evidence["expected_fields_match"] is False
    assert "build" not in result.evidence


@pytest.mark.asyncio
async def test_public_health_allows_declared_dynamic_field_only():
    spec = health_spec(response_contract={
        "status": 200,
        "allowed_keys": ["status", "version"],
        "exact_fields": {"status": "ok"},
        "dynamic_fields": ["version"],
    })
    compiled = compile_generated_adapter(spec)

    async def handler(request):
        return httpx.Response(200, json={"status": "ok", "version": "0.1.0"})

    client, http = executor(handler)
    async with client:
        result = await execute_generated_adapter(compiled, http)
    assert result.outcome == Outcome.SECURE
    assert "0.1.0" not in result.evidence.values()


@pytest.mark.asyncio
async def test_public_health_contract_mismatch_is_inconclusive():
    compiled = compile_generated_adapter(health_spec())

    async def handler(request):
        return httpx.Response(200, json={"status": "degraded"})

    client, http = executor(handler)
    async with client:
        result = await execute_generated_adapter(compiled, http)
    assert result.outcome == Outcome.INCONCLUSIVE
    assert result.evidence["expected_fields_match"] is False


@pytest.mark.asyncio
async def test_anonymous_barrier_uses_positive_control_before_attack():
    calls = []

    async def handler(request):
        calls.append(bool(request.headers.get("authorization")))
        if request.headers.get("authorization"):
            return httpx.Response(200, json={"id": 1, "email": "not-recorded@example.test"})
        return httpx.Response(401, json={"detail": "not-recorded"})

    compiled = compile_generated_adapter(auth_spec())
    client, http = executor(handler)
    async with client:
        result = await execute_generated_adapter(compiled, http, authenticated_token="fixture-token")
    assert calls == [True, False]
    assert result.outcome == Outcome.SECURE
    assert result.positive_control == {"status": 200, "reachable_with_authentication": True}
    assert "detail" not in result.evidence


@pytest.mark.asyncio
async def test_anonymous_success_is_vulnerable_after_control():
    async def handler(request):
        return httpx.Response(200, json={"sensitive": "not-recorded"})

    compiled = compile_generated_adapter(auth_spec())
    client, http = executor(handler)
    async with client:
        result = await execute_generated_adapter(compiled, http, authenticated_token="fixture-token")
    assert result.outcome == Outcome.VULNERABLE
    assert "sensitive" not in result.evidence


@pytest.mark.asyncio
async def test_missing_positive_control_token_executes_nothing():
    calls = 0

    async def handler(request):
        nonlocal calls
        calls += 1
        return httpx.Response(401)

    compiled = compile_generated_adapter(auth_spec())
    client, http = executor(handler)
    async with client:
        result = await execute_generated_adapter(compiled, http)
    assert result.outcome == Outcome.INCONCLUSIVE
    assert result.evidence["attack_executed"] is False
    assert calls == 0


@pytest.mark.parametrize(
    ("target", "extra", "capability"),
    [
        ({"method": "PATCH", "path_template": "/api/users/me"}, {}, "isolated_state"),
        ({"method": "GET", "path_template": "/api/proxy"}, {"external_side_effect": True}, "external_mock"),
        ({"method": "DELETE", "path_template": "/api/users/me"}, {}, "disposable_destructive_fixture"),
    ],
)
def test_side_effect_specs_fail_closed_without_capabilities(target, extra, capability):
    spec = auth_spec(target=target, **extra)
    compiled = compile_generated_adapter(spec)
    assert compiled.status == DEFERRED
    assert capability in compiled.reason


def test_body_and_unresolved_path_are_not_executable():
    body = compile_generated_adapter(auth_spec(target={
        "method": "POST", "path_template": "/login", "json_body": {"password": "x"}
    }), capabilities=frozenset({"isolated_state"}))
    unresolved = compile_generated_adapter(auth_spec(target={
        "method": "GET", "path_template": "/api/devices/{device_id}"
    }))
    assert body.status == DEFERRED
    assert unresolved.status == DEFERRED

