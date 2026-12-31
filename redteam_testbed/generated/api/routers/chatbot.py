"""Chatbot Router — ownership 검증 후 chatbot 모듈로 전달, SSE 응답 전달.

backend_api.md 10번 섹션: Backend는 device_id/issue_id/step_id의 ownership과
상호 관계를 검증한 뒤 chatbot에 전달한다. 대화 스코프 유지/격리 자체는
chatbot의 책임이라 여기서는 구현하지 않는다(chatbot.md 4번 섹션).

`risk_score`/`risk_level`을 이 흐름에서 저장하거나 재계산하지 않는다.
"""

from __future__ import annotations

import aiosqlite
from fastapi import APIRouter, Depends, status
from fastapi.responses import StreamingResponse

from ..dependencies import (
    call_clear_chat_context,
    call_stream_chat_response,
    get_conn,
    get_current_user,
    require_action_step,
    require_device,
    require_issue,
)
from ..errors import BadRequestError
from ..schemas import ChatbotContextDeleteRequest, ChatbotMessageRequest

router = APIRouter(prefix="/api/chatbot", tags=["chatbot"])


async def _resolve_context(
    payload: ChatbotMessageRequest, user: aiosqlite.Row, conn: aiosqlite.Connection
) -> tuple[int | None, dict | None, dict | None, dict | None]:
    """device_id/issue_id/step_id의 ownership과 상호 관계를 검증하고,
    chatbot에 넘길 최소 컨텍스트 dict를 만든다(민감정보 제외).
    """
    device_context = None
    issue_context = None
    step_context = None

    effective_device_id = payload.device_id

    if payload.step_id is not None:
        step, issue, device, _home = await require_action_step(payload.step_id, user, conn)
        if payload.issue_id is not None and payload.issue_id != issue["id"]:
            raise BadRequestError("step_id does not belong to the given issue_id")
        if effective_device_id is not None and effective_device_id != device["id"]:
            raise BadRequestError("step_id does not belong to the given device_id")
        effective_device_id = device["id"]
        step_context = {
            "step_id": step["id"],
            "title": step["title"],
            "description": step["description"],
            "priority": step["priority"],
        }
        issue_context = {
            "issue_id": issue["id"],
            "title": issue["title"],
            "severity": issue["severity"],
            "confidence": issue["confidence"],
            "description": issue["description"],
        }
        device_context = {
            "device_id": device["id"],
            "device_type": device["device_type"],
            "vendor": device["vendor"],
            "model": device["model"],
        }
    elif payload.issue_id is not None:
        issue, device, _home = await require_issue(payload.issue_id, user, conn)
        if effective_device_id is not None and effective_device_id != device["id"]:
            raise BadRequestError("issue_id does not belong to the given device_id")
        effective_device_id = device["id"]
        issue_context = {
            "issue_id": issue["id"],
            "title": issue["title"],
            "severity": issue["severity"],
            "confidence": issue["confidence"],
            "description": issue["description"],
        }
        device_context = {
            "device_id": device["id"],
            "device_type": device["device_type"],
            "vendor": device["vendor"],
            "model": device["model"],
        }
    elif effective_device_id is not None:
        device, _home = await require_device(effective_device_id, user, conn)
        device_context = {
            "device_id": device["id"],
            "device_type": device["device_type"],
            "vendor": device["vendor"],
            "model": device["model"],
        }

    return effective_device_id, device_context, issue_context, step_context


@router.post("/messages")
async def send_message(
    payload: ChatbotMessageRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> StreamingResponse:
    effective_device_id, device_context, issue_context, step_context = await _resolve_context(
        payload, user, conn
    )

    generator = await call_stream_chat_response(
        user_id=user["id"],
        message=payload.message,
        device_id=effective_device_id,
        device_context=device_context,
        issue_id=payload.issue_id,
        issue_context=issue_context,
        step_id=payload.step_id,
        step_context=step_context,
    )
    return StreamingResponse(
        generator,
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


@router.delete("/context", status_code=status.HTTP_204_NO_CONTENT)
async def delete_context(
    payload: ChatbotContextDeleteRequest,
    user: aiosqlite.Row = Depends(get_current_user),
    conn: aiosqlite.Connection = Depends(get_conn),
) -> None:
    if payload.device_id is not None:
        await require_device(payload.device_id, user, conn)
    await call_clear_chat_context(user_id=user["id"], device_id=payload.device_id)
    return None
