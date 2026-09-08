"""SafeHome Backend API — FastAPI 앱 진입점(backend_api 소유).

기동 시 DB 스키마를 초기화하고(`init_db`, 기존 데이터는 지우지 않음),
CORS와 공통 예외 핸들러를 등록한 뒤 `generated/plan.md` 4번 섹션 API
계약에 대응하는 Router들을 붙인다.

`python -m generated.api.main`으로 직접 실행하면 `generated/api/openapi.json`을
현재 라우트 기준으로 재생성한다(backend_api.md 4번 섹션 "OpenAPI").
"""

from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from generated.shared.db import init_db

from .dependencies import CORS_ALLOWED_ORIGINS
from .errors import register_exception_handlers
from .routers import (
    action_steps,
    auth,
    chatbot,
    devices,
    guide,
    homes,
    notifications,
    rpi_agent,
    scan,
    security_issues,
    users,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("safehome.api")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    logger.info("safehome_api_started")
    yield


app = FastAPI(
    title="SafeHome API",
    description="가정 내 IoT 기기 보안 스캔/분석/가이드/챗봇 REST API",
    version="0.1.0",
    lifespan=lifespan,
)

_origins = ["*"] if CORS_ALLOWED_ORIGINS.strip() == "*" else [
    o.strip() for o in CORS_ALLOWED_ORIGINS.split(",") if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_origins,
    allow_credentials=False,  # Bearer 토큰 방식이라 쿠키 자격증명 공유가 필요 없다.
    allow_methods=["*"],
    allow_headers=["*"],
)

register_exception_handlers(app)

app.include_router(auth.router)
app.include_router(users.router)
app.include_router(homes.router)
app.include_router(devices.router)
app.include_router(scan.router)
app.include_router(rpi_agent.router)
app.include_router(security_issues.router)
app.include_router(guide.router)
app.include_router(action_steps.router)
app.include_router(chatbot.router)
app.include_router(notifications.router)


@app.get("/health", tags=["meta"])
async def health() -> dict:
    """Backend 자체 헬스체크(공개, 민감정보 없음). RPi Agent의 /health와는 별개다."""
    return {"status": "ok"}


def _write_openapi_json() -> Path:
    schema = app.openapi()
    out_path = Path(__file__).parent / "openapi.json"
    out_path.write_text(json.dumps(schema, indent=2, ensure_ascii=False), encoding="utf-8")
    return out_path


if __name__ == "__main__":
    path = _write_openapi_json()
    print(f"wrote {path}")
