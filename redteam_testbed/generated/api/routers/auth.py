"""Auth Router — 회원가입/로그인/로그아웃/비밀번호 재설정.

backend_api.md 5번 섹션(로그인 유지: remember_me 분기)을 구현한다.

NOTE(gap, backend_api -> Orchestrator): 이 MVP는 JWT를 서버 측 세션 저장 없이
발급/검증한다(`data`의 스키마에 세션/토큰 블록리스트 테이블이 없다). 따라서
`/api/auth/logout`은 서버 측 토큰 무효화를 수행하지 못하고 204만 반환한다
(클라이언트가 토큰을 버리는 것으로 로그아웃을 완성한다). 진짜 서버 측 무효화가
필요하면 `data`가 세션/revocation 테이블을 추가해야 한다(plan.md 8번 섹션에
새 UNRESOLVED로 등록 필요 — Orchestrator 판단 필요).

NOTE(gap): plan.md의 signup 요청에는 "name"이 있으나 users 테이블에 name
컬럼이 없어(schemas.py 상단 NOTE 참고) 여기서 받지 않는다.
"""

from __future__ import annotations

import logging

import aiosqlite
from fastapi import APIRouter, Depends, status

from generated.shared import db as data_db

from ..dependencies import (
    create_access_token,
    get_conn,
    get_current_user,
    hash_password,
    update_user_password_hash,
    verify_password,
)
from ..errors import BadRequestError, ConflictError, UnauthorizedError
from ..schemas import (
    LoginRequest,
    LoginResponse,
    PasswordResetConfirmRequest,
    PasswordResetRequestRequest,
    SignupRequest,
    UserResponse,
)

logger = logging.getLogger("safehome.api")

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/signup", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def signup(
    payload: SignupRequest, conn: aiosqlite.Connection = Depends(get_conn)
) -> UserResponse:
    existing = await data_db.get_user_by_email(conn, payload.email)
    if existing is not None:
        raise ConflictError("email already registered")
    async with data_db.transaction(conn):
        user_id = await data_db.create_user(conn, payload.email, hash_password(payload.password))
    user = await data_db.get_user_by_id(conn, user_id)
    return UserResponse(**dict(user))


@router.post("/login", response_model=LoginResponse)
async def login(
    payload: LoginRequest, conn: aiosqlite.Connection = Depends(get_conn)
) -> LoginResponse:
    user = await data_db.get_user_by_email(conn, payload.email)
    # 계정 존재 여부를 노출하지 않기 위해 항상 동일한 401 메시지를 쓴다.
    invalid = UnauthorizedError("invalid email or password")
    if user is None:
        raise invalid
    if not verify_password(payload.password, user["password_hash"]):
        raise invalid
    token, expires_in = create_access_token(user["id"], remember_me=payload.remember_me)
    return LoginResponse(access_token=token, expires_in=expires_in)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(user: aiosqlite.Row = Depends(get_current_user)) -> None:
    # 위 모듈 docstring의 GAP 참고: 서버 측 revocation 저장소가 없어 no-op.
    return None


@router.post("/password-reset/request", status_code=status.HTTP_202_ACCEPTED)
async def request_password_reset(
    payload: PasswordResetRequestRequest, conn: aiosqlite.Connection = Depends(get_conn)
) -> None:
    user = await data_db.get_user_by_email(conn, payload.email)
    if user is not None:
        async with data_db.transaction(conn):
            token = await data_db.generate_password_reset_token(conn, user["id"])
        # NOTE(gap, plan.md 8-6 UNRESOLVED): 이메일 발송 연동이 미확정이라 실제
        # 발송은 하지 않는다. 토큰 값 자체는 로그에 남기지 않는다.
        logger.info("password_reset_token_issued user_id=%s", user["id"])
        _ = token
    # 계정 존재 여부와 무관하게 동일한 202를 반환한다(acceptance_criteria.md 1번).
    return None


@router.post("/password-reset/confirm", status_code=status.HTTP_204_NO_CONTENT)
async def confirm_password_reset(
    payload: PasswordResetConfirmRequest, conn: aiosqlite.Connection = Depends(get_conn)
) -> None:
    try:
        async with data_db.transaction(conn):
            user_id = await data_db.consume_password_reset_token(conn, payload.token)
            await update_user_password_hash(conn, user_id, hash_password(payload.new_password))
    except data_db.NotFoundError as exc:
        raise BadRequestError("invalid or expired reset token") from exc
    return None
