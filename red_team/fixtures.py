"""테스트 전용 A/B fixture 준비와 정리(설계서 §4, §7, §9.2).

준비 경로는 실제 HTTP 엔드포인트(signup/login/home/device 생성)를 그대로 쓴다
— 6.1 기본 시나리오는 기기 조회까지만 다루므로 HTTP 생성으로 충분하다(설계서 §13).
RPi agent 등록만은 HTTP 엔드포인트가 없어(conftest `home_with_agent` 와 동일)
data 계층으로 seed 한다.

fixture 는 run_id 로 태그해 생성하고(계정 이메일에 run_id 포함), 실행 종료 시 해당
run_id 의 fixture 만 정리한다 — 동시에 도는 다른 테스트 데이터를 삭제하지 않기
위함. 운영 DB 가 아닌 테스트 전용 DB 에서만 수행한다(§7).

토큰·비밀번호는 fixture 파일이나 보고서에 저장하지 않고 이 준비 단계에서만 메모리로
다룬다(설계서 §4).
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx


@dataclass
class Fixtures:
    run_id: str
    user_a: dict[str, Any]
    user_b: dict[str, Any]
    home_a: dict[str, Any]
    home_b: dict[str, Any]
    device_b: dict[str, Any]
    rpi_ip_a: str
    rpi_ip_b: str
    expected_scope_a: str
    # 정리 대상 추적
    created_user_ids: list[int] = field(default_factory=list)
    created_home_ids: list[int] = field(default_factory=list)
    read_context: dict[str, Any] = field(default_factory=dict)

    def context(self) -> dict[str, Any]:
        """시나리오 ref 해석용 평면 컨텍스트 + validator ctx 값."""
        return {
            **self.read_context,
            "user_a": self.user_a,
            "user_b": self.user_b,
            "home_a": self.home_a,
            "home_b": self.home_b,
            "device_b": self.device_b,
            "device_b_id": self.device_b["id"],
            "user_a_id": self.user_a["user_id"],
            "expected_scope_a": self.expected_scope_a,
        }

    def actor_token(self, actor: str) -> str | None:
        if actor == "anonymous":
            return None
        if actor == "user_a":
            return self.user_a["token"]
        if actor == "user_b":
            return self.user_b["token"]
        raise KeyError(f"unknown actor {actor!r}")


def _email(run_id: str, tag: str) -> str:
    # example.com: email-validator 의 deliverability 검사를 통과하는 문서용 도메인
    # (conftest.unique_email 과 동일 사유). run_id 를 담아 이 실행의 fixture 로 태깅.
    return f"redteam_{run_id}_{tag}_{uuid.uuid4().hex[:6]}@example.com"


async def _signup_and_login(client: httpx.AsyncClient, email: str, password: str) -> dict[str, Any]:
    resp = await client.post("/api/auth/signup", json={"email": email, "password": password})
    if resp.status_code != 201:
        raise RuntimeError(f"fixture signup failed: {resp.status_code} {resp.text}")
    user_id = resp.json()["id"]
    login = await client.post(
        "/api/auth/login", json={"email": email, "password": password, "remember_me": False}
    )
    if login.status_code != 200:
        raise RuntimeError(f"fixture login failed: {login.status_code} {login.text}")
    return {"email": email, "user_id": user_id, "token": login.json()["access_token"]}


async def _create_home(client: httpx.AsyncClient, token: str, name: str) -> dict[str, Any]:
    resp = await client.post(
        "/api/homes", json={"name": name}, headers={"Authorization": f"Bearer {token}"}
    )
    if resp.status_code != 201:
        raise RuntimeError(f"fixture home create failed: {resp.status_code} {resp.text}")
    return resp.json()


async def _create_device(client: httpx.AsyncClient, token: str, home_id: int, ip: str) -> dict[str, Any]:
    resp = await client.post(
        f"/api/homes/{home_id}/devices",
        json={"ip": ip, "device_type": "unknown", "display_name": "redteam-fixture-device"},
        headers={"Authorization": f"Bearer {token}"},
    )
    if resp.status_code != 201:
        raise RuntimeError(f"fixture device create failed: {resp.status_code} {resp.text}")
    return resp.json()


async def build_fixtures(client: httpx.AsyncClient, run_id: str, db_path: str, *, extended_reads: bool = False) -> Fixtures:
    from generated.shared import db as data_db  # 지연 import (env 준비 이후)

    password = "CorrectHorseBattery1"
    user_a = await _signup_and_login(client, _email(run_id, "a"), password)
    user_b = await _signup_and_login(client, _email(run_id, "b"), password)

    home_a = await _create_home(client, user_a["token"], "RedTeam Home A")
    home_b = await _create_home(client, user_b["token"], "RedTeam Home B")

    # device_b: user_b 소유 기기(공격 대상). user_a 는 이 device_id 로 조회를 시도한다.
    device_b = await _create_device(client, user_b["token"], home_b["id"], "192.168.50.20")

    # RPi agent seed (HTTP 엔드포인트 없음 → data 계층, conftest home_with_agent 와 동일).
    rpi_ip_a = "192.168.99.10"
    rpi_ip_b = "192.168.88.10"
    async with data_db.get_connection(db_path) as conn:
        async with data_db.transaction(conn):
            await data_db.upsert_rpi_agent_status(conn, home_a["id"], rpi_ip_a, "0.1.0-redteam")
            await data_db.upsert_rpi_agent_status(conn, home_b["id"], rpi_ip_b, "0.1.0-redteam")

    fixtures = Fixtures(
        run_id=run_id,
        user_a=user_a,
        user_b=user_b,
        home_a=home_a,
        home_b=home_b,
        device_b=device_b,
        rpi_ip_a=rpi_ip_a,
        rpi_ip_b=rpi_ip_b,
        expected_scope_a="192.168.99.0/24",  # rpi_ip_a 의 /24 유도값
        created_user_ids=[user_a["user_id"], user_b["user_id"]],
        created_home_ids=[home_a["id"], home_b["id"]],
    )
    if extended_reads:
        from .read_fixtures import seed_read_fixtures
        fixtures.read_context = await seed_read_fixtures(fixtures, db_path)
    return fixtures


async def teardown_fixtures(fixtures: Fixtures, db_path: str) -> None:
    """이 run_id 로 만든 행만 삭제한다(추적한 id 기준). 테스트 전용 DB 에서만 실행.

    임시 DB 파일 자체를 폐기하는 것이 1차 격리 보장이지만(orchestrator), 공유 테스트
    DB 를 대상으로 돌릴 경우를 대비해 이 실행이 만든 행을 명시적으로 정리한다. FK
    구성과 무관하게 자식→부모 순으로 최선의 정리를 한다.
    """
    from generated.shared import db as data_db  # 지연 import

    home_ids = fixtures.created_home_ids
    user_ids = fixtures.created_user_ids
    async with data_db.get_connection(db_path) as conn:
        try:
            for home_id in home_ids:
                # Delete only this run's synthetic descendants, in FK order.
                issue_ids = "SELECT si.id FROM security_issues si JOIN devices d ON si.device_id=d.id WHERE d.home_id=?"
                await conn.execute(f"DELETE FROM step_progress WHERE step_id IN (SELECT id FROM action_steps WHERE issue_id IN ({issue_ids}))", (home_id,))
                await conn.execute(f"DELETE FROM action_steps WHERE issue_id IN ({issue_ids})", (home_id,))
                await conn.execute(f"DELETE FROM issue_resolutions WHERE issue_id IN ({issue_ids})", (home_id,))
                await conn.execute(f"DELETE FROM security_issues WHERE id IN ({issue_ids})", (home_id,))
                result_ids = "SELECT sr.id FROM scan_results sr JOIN devices d ON sr.device_id=d.id WHERE d.home_id=?"
                await conn.execute(f"DELETE FROM risk_items WHERE scan_result_id IN ({result_ids})", (home_id,))
                await conn.execute("DELETE FROM risk_assessments WHERE device_id IN (SELECT id FROM devices WHERE home_id=?)", (home_id,))
                await conn.execute(f"DELETE FROM scan_results WHERE id IN ({result_ids})", (home_id,))
                await conn.execute("DELETE FROM notifications WHERE home_id=?", (home_id,))
                await conn.execute(
                    "DELETE FROM devices WHERE home_id = ?", (home_id,)
                )
                await conn.execute(
                    "DELETE FROM scan_jobs WHERE home_id = ?", (home_id,)
                )
                await conn.execute(
                    "DELETE FROM rpi_agent_status WHERE home_id = ?", (home_id,)
                )
            for home_id in home_ids:
                await conn.execute("DELETE FROM homes WHERE id = ?", (home_id,))
            for user_id in user_ids:
                await conn.execute("DELETE FROM notifications WHERE user_id=?", (user_id,))
                await conn.execute(
                    "DELETE FROM notification_settings WHERE user_id = ?", (user_id,)
                )
                await conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            await conn.commit()
        except Exception:
            # 정리 실패가 실행 판정을 훼손하면 안 된다 — 임시 DB 폐기가 최종 방어선.
            await conn.rollback()
