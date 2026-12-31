"""HttpExecutor — 허용된 시나리오를 결정적으로 실행(설계서 §3, §7).

- 요청 수(시나리오당), 타임아웃, 리디렉션 미추종을 강제한다.
- Authorization 헤더/토큰은 **기록하지 않는다**(설계서 §4.3). 반환 레코드의
  `body`(파싱된 JSON)는 메모리 내 판정용일 뿐, reporter 는 이를 저장하지 않고
  validators 가 뽑은 최소 필드만 증거로 남긴다.
"""

from __future__ import annotations

import time
import asyncio
from dataclasses import dataclass, field
from typing import Any

import httpx

from .config import Limits


class RequestBudgetExceeded(RuntimeError):
    pass


@dataclass
class ExecutionRecord:
    method: str
    path: str
    status: int | None
    elapsed_ms: float
    body: Any = None  # 메모리 내 판정용(비저장)
    error: str | None = None

    def evidence(self) -> dict[str, Any]:
        """저장 가능한 최소 증거(토큰/본문 전체 제외)."""
        return {
            "method": self.method,
            "path": self.path,
            "status": self.status,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "error": self.error,
        }


class HttpExecutor:
    def __init__(self, client: httpx.AsyncClient, limits: Limits) -> None:
        self._client = client
        self._limits = limits
        self._count = 0

    def reset_budget(self) -> None:
        self._count = 0

    @property
    def request_count(self) -> int:
        return self._count

    async def execute(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> ExecutionRecord:
        if self._count >= self._limits.max_requests_per_scenario:
            raise RequestBudgetExceeded(
                f"scenario request budget of {self._limits.max_requests_per_scenario} exceeded"
            )
        self._count += 1

        headers: dict[str, str] = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"  # 절대 기록하지 않음

        started = time.perf_counter()
        try:
            resp = await asyncio.wait_for(self._client.request(
                method,
                path,
                headers=headers or None,
                json=json_body,
                timeout=self._limits.timeout_seconds,
            ), timeout=self._limits.timeout_seconds)
        except (httpx.TimeoutException, asyncio.TimeoutError) as exc:
            elapsed = (time.perf_counter() - started) * 1000
            return ExecutionRecord(method.upper(), path, None, elapsed, error=f"timeout: {type(exc).__name__}")
        except httpx.HTTPError as exc:
            elapsed = (time.perf_counter() - started) * 1000
            return ExecutionRecord(method.upper(), path, None, elapsed, error=f"http_error: {type(exc).__name__}")

        elapsed = (time.perf_counter() - started) * 1000
        body: Any = None
        try:
            body = resp.json()
        except ValueError:
            body = None
        return ExecutionRecord(method.upper(), path, resp.status_code, elapsed, body=body)
