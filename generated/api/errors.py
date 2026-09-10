"""SafeHome Backend API — 공통 에러 타입과 예외 핸들러(backend_api 소유).

CLAUDE.md 11번 섹션 / backend_api.md 11번 섹션 원칙:
    에러 응답에 Stack Trace, 내부 파일 경로, SQL Query, Secret, Token, 내부
    예외 상세를 포함하지 않는다.

이 모듈이 정의하는 것은 "HTTP 에러 표현"이지 HTTP DTO 자체가 아니다 —
`ErrorResponse`는 schemas.py에 있고 여기서는 예외 클래스와 핸들러만 다룬다.
"""

from __future__ import annotations

import logging

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from generated.shared.db import (
    InvalidRpiIpAddressError,
    InvalidScanTransitionError,
    NotFoundError,
)

logger = logging.getLogger("safehome.api")


class ApiError(Exception):
    """모든 backend_api 의도적 에러 응답의 기반 클래스.

    `detail`은 사용자에게 그대로 노출해도 안전한 문자열이어야 한다 —
    내부 예외 메시지(str(exc))를 그대로 여기 담지 않는다.
    """

    status_code: int = status.HTTP_400_BAD_REQUEST

    def __init__(self, detail: str, status_code: int | None = None) -> None:
        super().__init__(detail)
        self.detail = detail
        if status_code is not None:
            self.status_code = status_code


class BadRequestError(ApiError):
    status_code = status.HTTP_400_BAD_REQUEST


class UnauthorizedError(ApiError):
    status_code = status.HTTP_401_UNAUTHORIZED


class ForbiddenError(ApiError):
    status_code = status.HTTP_403_FORBIDDEN


class NotFoundApiError(ApiError):
    status_code = status.HTTP_404_NOT_FOUND


class ConflictError(ApiError):
    status_code = status.HTTP_409_CONFLICT


class ValidationApiError(ApiError):
    status_code = status.HTTP_422_UNPROCESSABLE_ENTITY


class UpstreamUnavailableError(ApiError):
    """RPi / analysis / guide / chatbot 등 외부·타 Agent 모듈 호출 실패."""

    status_code = status.HTTP_502_BAD_GATEWAY


class ServiceUnavailableError(ApiError):
    """아직 구현되지 않았거나(다음 Phase 예정) 일시적으로 쓸 수 없는 기능."""

    status_code = status.HTTP_503_SERVICE_UNAVAILABLE


def register_exception_handlers(app: FastAPI) -> None:
    """main.py에서 앱 생성 직후 호출한다."""

    @app.exception_handler(ApiError)
    async def _handle_api_error(request: Request, exc: ApiError) -> JSONResponse:
        return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})

    @app.exception_handler(InvalidScanTransitionError)
    async def _handle_invalid_transition(
        request: Request, exc: InvalidScanTransitionError
    ) -> JSONResponse:
        # data 계층 예외 메시지는 상태값(enum.value) 문자열만 담고 있어 노출해도
        # 안전하다(내부 경로/쿼리 없음) — 그대로 노출한다.
        return JSONResponse(status_code=status.HTTP_409_CONFLICT, content={"detail": str(exc)})

    @app.exception_handler(NotFoundError)
    async def _handle_not_found(request: Request, exc: NotFoundError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": "not found"})

    @app.exception_handler(InvalidRpiIpAddressError)
    async def _handle_invalid_rpi_ip(
        request: Request, exc: InvalidRpiIpAddressError
    ) -> JSONResponse:
        # data 계층 예외 메시지는 잘못된 입력값 자체만 담고 있어 노출해도 안전하다
        # (내부 경로/쿼리/Secret 없음) — 422로 매핑해 클라이언트 입력 오류임을 알린다.
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, content={"detail": str(exc)}
        )

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # pydantic의 raw errors()는 ctx에 예외 객체(ValueError 등)를 담을 수
        # 있어 그대로 JSON 직렬화하면 실패한다 — loc/msg/type만 안전하게 추린다
        # (내부 경로/Stack Trace는 원래도 여기 없다).
        safe_errors = [
            {"loc": list(e.get("loc", [])), "msg": str(e.get("msg", "")), "type": e.get("type", "")}
            for e in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": "invalid request", "errors": safe_errors},
        )

    @app.exception_handler(Exception)
    async def _handle_unexpected(request: Request, exc: Exception) -> JSONResponse:
        # 실제 예외는 서버 로그에만 남기고(Stack Trace 포함), 응답에는
        # 절대 노출하지 않는다.
        logger.exception("unhandled_exception path=%s", request.url.path)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "internal server error"},
        )
