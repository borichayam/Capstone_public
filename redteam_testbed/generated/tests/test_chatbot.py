"""Chatbot tests — acceptance_criteria.md §9, tester.md §11.

No real OpenAI calls are made (OPENAI_API_KEY is unset in the test
environment — see conftest.py — so `chatbot.py`'s own documented "no key"
fallback path is exercised, which is itself deterministic and still proves
the SSE framing/[DONE] contract end to end). Context-isolation and
ownership-gating logic is tested directly against `generated/chatbot/` and
via the HTTP layer (`generated/api/routers/chatbot.py`).
"""

from __future__ import annotations

import pytest

from .conftest import auth_headers
from generated.chatbot import chatbot as chatbot_module
from generated.chatbot.prompts import GENERAL_CONTEXT_NOTE, build_context_block, redact_sensitive
from generated.chatbot.sse_utils import IncompleteChunkBuffer, StreamBuffer, format_done_event, format_sse_event

pytestmark = pytest.mark.asyncio


# ---------------------------------------------------------------------------
# SSE framing
# ---------------------------------------------------------------------------


async def test_format_sse_event_and_done_marker_shape():
    event = format_sse_event("hello")
    assert event == "data: hello\n\n"
    assert format_done_event() == "data: [DONE]\n\n"
    assert format_sse_event("") is None


async def test_stream_buffer_does_not_flush_tiny_fragments_immediately():
    buf = StreamBuffer(min_flush_chars=24, max_buffer_chars=400)
    # A short delta with no sentence boundary should NOT be flushed yet.
    assert buf.add("Hi") is None
    assert buf.pending_text() == "Hi"


async def test_stream_buffer_flushes_on_boundary_once_min_length_reached():
    buf = StreamBuffer(min_flush_chars=10, max_buffer_chars=400)
    assert buf.add("short") is None
    event = buf.add("er sentence. ")
    assert event is not None
    assert event.startswith("data: ")
    assert event.endswith("\n\n")


async def test_stream_buffer_force_flushes_past_max_length_even_without_boundary():
    buf = StreamBuffer(min_flush_chars=1000, max_buffer_chars=20)
    event = buf.add("a" * 25)  # no boundary char, but exceeds max_buffer_chars
    assert event is not None


async def test_stream_buffer_flush_emits_remaining_text_once_at_stream_end():
    buf = StreamBuffer(min_flush_chars=1000, max_buffer_chars=1000)
    buf.add("leftover text")
    event = buf.flush()
    assert event == "data: leftover text\n\n"
    assert buf.flush() is None  # nothing left the second time


async def test_incomplete_chunk_buffer_only_returns_fully_terminated_events():
    buf = IncompleteChunkBuffer()
    # A chunk boundary that splits an event mid-way must not be surfaced as
    # a "complete" event yet.
    events = buf.feed("data: partial")
    assert events == []
    assert buf.remainder() == "data: partial"

    events2 = buf.feed(" continued\n\ndata: next\n\n")
    assert events2 == ["data: partial continued\n\n", "data: next\n\n"]
    assert buf.remainder() == ""


# ---------------------------------------------------------------------------
# Context isolation (device/issue/step, general vs device)
# ---------------------------------------------------------------------------


async def test_general_context_block_has_no_device_info():
    block = build_context_block(None, None, None)
    assert block == GENERAL_CONTEXT_NOTE
    assert "device" not in block.lower() or "기기" not in block  # sanity: no leaked device id


async def test_device_context_block_only_contains_that_devices_info():
    block = build_context_block({"device_id": 7, "device_type": "cctv", "vendor": "Acme", "model": None}, None, None)
    assert "id=7" in block
    assert "cctv" in block
    assert "Acme" in block


async def test_device_context_does_not_leak_other_devices_fields():
    device_a = {"device_id": 1, "device_type": "router", "vendor": "VendorA", "model": "ModelA"}
    device_b = {"device_id": 2, "device_type": "smart_plug", "vendor": "VendorB", "model": "ModelB"}
    block_a = build_context_block(device_a, None, None)
    block_b = build_context_block(device_b, None, None)
    assert "VendorB" not in block_a
    assert "VendorA" not in block_b
    assert "id=1" not in block_b
    assert "id=2" not in block_a


async def test_issue_and_step_context_are_included_when_given():
    device = {"device_id": 1, "device_type": "router", "vendor": None, "model": None}
    issue = {"issue_id": "PORT-1", "title": "Telnet exposed", "severity": "high", "confidence": "confirmed", "description": "why"}
    step = {"step_id": 5, "title": "Disable telnet", "description": "how", "priority": "required"}
    block = build_context_block(device, issue, step)
    assert "PORT-1" in block
    assert "Telnet exposed" in block
    assert "Disable telnet" in block
    assert "이 단계가 이해되지 않나요" in block


async def test_redact_sensitive_masks_labeled_secrets_and_long_tokens():
    text = "my wifi password: hunter2hunter2 and api_key: sk-abcdefghijklmnopqrstuvwxyz0123456789"
    redacted = redact_sensitive(text)
    assert "hunter2hunter2" not in redacted
    assert "sk-abcdefghijklmnopqrstuvwxyz0123456789" not in redacted


async def test_redact_sensitive_leaves_ordinary_text_alone():
    text = "이 기기는 안전한가요?"
    assert redact_sensitive(text) == text


# ---------------------------------------------------------------------------
# Session memory: device-scoped isolation, no DB persistence, clear_context
# ---------------------------------------------------------------------------


async def test_sessions_are_isolated_per_user_and_device():
    chatbot_module._sessions.clear()
    s1 = chatbot_module._get_or_create_session(user_id=1, device_id=10)
    s2 = chatbot_module._get_or_create_session(user_id=1, device_id=20)
    s3 = chatbot_module._get_or_create_session(user_id=2, device_id=10)
    assert s1 is not s2
    assert s1 is not s3
    s1.turns.append({"role": "user", "content": "hello device 10"})
    assert list(s2.turns) == []  # device 20's session unaffected by device 10's history


async def test_clear_context_only_removes_the_targeted_scope():
    chatbot_module._sessions.clear()
    chatbot_module._get_or_create_session(user_id=1, device_id=10).turns.append({"role": "user", "content": "x"})
    chatbot_module._get_or_create_session(user_id=1, device_id=None).turns.append({"role": "user", "content": "y"})

    await chatbot_module.clear_context(user_id=1, device_id=10)

    assert chatbot_module._session_key(1, 10) not in chatbot_module._sessions
    assert chatbot_module._session_key(1, None) in chatbot_module._sessions  # general context untouched


async def test_chat_history_is_only_in_process_memory_not_a_db_table():
    """MVP scope: no chat/message table exists in the schema at all."""
    schema_text = (
        (chatbot_module.__file__.rsplit("chatbot", 1)[0])
    )
    import pathlib

    schema_sql = (pathlib.Path(__file__).resolve().parents[1] / "shared" / "schema.sql").read_text(encoding="utf-8")
    for forbidden in ("chat_messages", "chat_history", "conversations"):
        assert forbidden not in schema_sql.lower()


# ---------------------------------------------------------------------------
# stream_chat_response(): deterministic "no API key" fallback path (no
# network calls), still produces valid SSE framing ending in [DONE].
# ---------------------------------------------------------------------------


async def test_stream_chat_response_without_api_key_yields_fallback_and_done(monkeypatch):
    monkeypatch.setattr(chatbot_module, "_client_init_attempted", False)
    monkeypatch.setattr(chatbot_module, "_client", None)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    events = []
    async for event in chatbot_module.stream_chat_response(
        user_id=999,
        message="hi",
        device_id=None,
        device_context=None,
        issue_id=None,
        issue_context=None,
        step_id=None,
        step_context=None,
    ):
        events.append(event)

    assert events, "expected at least the fallback message + [DONE]"
    assert events[-1] == "data: [DONE]\n\n"
    assert any("보안 도우미" in e for e in events[:-1])


# ---------------------------------------------------------------------------
# HTTP layer: ownership gating happens in backend_api, before chatbot is
# ever called (acceptance_criteria.md §9)
# ---------------------------------------------------------------------------


async def test_chatbot_message_rejects_device_owned_by_another_user(client, signed_up_user, second_user, home):
    headers = auth_headers(signed_up_user["token"])
    dev = await client.post(f"/api/homes/{home['id']}/devices", json={"ip": "192.168.44.5"}, headers=headers)
    device_id = dev.json()["id"]

    other_headers = auth_headers(second_user["token"])
    resp = await client.post(
        "/api/chatbot/messages", json={"message": "hi", "device_id": device_id}, headers=other_headers
    )
    assert resp.status_code in (403, 404)


async def test_chatbot_message_rejects_mismatched_issue_and_device(client, signed_up_user, home, conn):
    import datetime as dt

    from generated.shared import db as data_db
    from generated.shared.models import (
        AuthProbeMethod,
        AuthProbeResult,
        Confidence,
        DeviceInfo,
        IssueStatus,
        RiskItemResult,
        RiskLevel,
        SecurityIssue,
    )

    headers = auth_headers(signed_up_user["token"])
    dev_a = await client.post(f"/api/homes/{home['id']}/devices", json={"ip": "192.168.44.6"}, headers=headers)
    dev_b = await client.post(f"/api/homes/{home['id']}/devices", json={"ip": "192.168.44.7"}, headers=headers)
    device_a_id = dev_a.json()["id"]
    device_b_id = dev_b.json()["id"]

    async with data_db.transaction(conn):
        scan_id = await data_db.create_scan_job(
            conn, home_id=home["id"], requested_by=signed_up_user["user_id"], target_scope="192.168.44.0/24", consent_snapshot=False
        )
    issue = SecurityIssue(
        id="CHAT-TEST-1",
        device_id=device_a_id,
        item_number=2,
        title="t",
        severity=RiskLevel.HIGH,
        confidence=Confidence.CONFIRMED,
        description="d",
        possible_impacts=[],
        evidence="e",
        detection_method=None,
        affected_port=23,
        affected_service="telnet",
        detected_at=dt.datetime.now(dt.timezone.utc),
        status=IssueStatus.OPEN,
    )
    device_info = DeviceInfo(
        ip="192.168.44.6", mac=None, hostname=None, ports=[], services=[], os_fingerprint=None, os_cpe=None,
        tls=[], nse_findings=[], auth_probe=AuthProbeResult(method=AuthProbeMethod.PASSIVE, raw_result="x"),
        scan_time=dt.datetime.now(dt.timezone.utc),
    )
    risk_items = [RiskItemResult(item_number=n, raw_value=0.0, confidence=Confidence.CONFIRMED, scoring_rule_version="draft-v1") for n in range(1, 9)]
    async with data_db.transaction(conn):
        await data_db.save_scan_analysis_result(
            conn, scan_id=scan_id, device_id=device_a_id, device_info=device_info,
            risk_items=risk_items, security_issues=[issue], risk_score=1.0,
            risk_level=RiskLevel.LOW, risk_calculation_version="draft-v1",
        )

    # issue belongs to device_a, but the request claims device_b -> reject.
    resp = await client.post(
        "/api/chatbot/messages",
        json={"message": "hi", "device_id": device_b_id, "issue_id": issue.id},
        headers=headers,
    )
    assert resp.status_code == 400


async def test_chatbot_delete_context_requires_ownership_of_device(client, signed_up_user, second_user, home):
    headers = auth_headers(signed_up_user["token"])
    dev = await client.post(f"/api/homes/{home['id']}/devices", json={"ip": "192.168.44.9"}, headers=headers)
    device_id = dev.json()["id"]

    other_headers = auth_headers(second_user["token"])
    resp = await client.request("DELETE", "/api/chatbot/context", json={"device_id": device_id}, headers=other_headers)
    assert resp.status_code in (403, 404)


async def test_chatbot_message_streams_sse_and_terminates_with_done(client, signed_up_user):
    headers = auth_headers(signed_up_user["token"])
    async with client.stream(
        "POST", "/api/chatbot/messages", json={"message": "hello"}, headers=headers
    ) as resp:
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/event-stream")
        raw = b""
        async for chunk in resp.aiter_bytes():
            raw += chunk
    text = raw.decode("utf-8")
    assert text.endswith("data: [DONE]\n\n")


async def test_chatbot_delete_context_general_scope_returns_204(client, signed_up_user):
    headers = auth_headers(signed_up_user["token"])
    resp = await client.request("DELETE", "/api/chatbot/context", json={}, headers=headers)
    assert resp.status_code == 204
