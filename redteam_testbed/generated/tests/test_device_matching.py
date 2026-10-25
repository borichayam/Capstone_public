"""Device 매칭/병합(수동 등록 <-> 스캔 발견) 테스트.

배경: 사용자 요구사항 "수동 등록 기기와 추후 RPi 스캔 발견 기기가 중복
생성되지 않고 매칭/병합되어야 한다"에 대해 코드를 조사한 결과, 이 동일성
판정 로직은 `generated/shared/db.py::upsert_device()`에 이미 구현돼 있고
수동 등록(`POST /api/homes/{home_id}/devices` ->
`routers/devices.py::create_device`)과 스캔 결과 반영
(`POST /api/rpi/scan` -> `routers/rpi_agent.py::submit_scan_result`, 이
경로가 내부적으로 호출하는 것도 동일한 `upsert_device`) 양쪽에서 공유된다.

이 파일은 새 매칭 로직을 만드는 게 아니라, 기존 `upsert_device`의 동작이
사용자가 요구한 4가지 시나리오를 실제로 만족하는지 회귀 테스트로 고정한다
(acceptance_criteria.md에 이 항목이 별도로 명시돼 있지는 않으나, data/
backend_api 소유 영역의 기존 구현 동작을 검증하는 것이므로 tester 권한
범위 안이다). `upsert_device` 자체를 직접 호출하는 단위 테스트에 집중하고
(파이프라인 전체는 test_scan.py/test_integration.py가 이미 커버),
Case 1/4는 실제 수동 등록 HTTP 경로까지 함께 확인한다.

매칭 우선순위(db.py 370번대 `upsert_device` docstring/구현 기준):
  1. mac이 주어지면 `home_id + mac` 정확 일치로 매칭.
  2. 못 찾으면 `home_id + ip + mac IS NULL`인 기존 row로 매칭
     (아직 MAC을 모르는 수동 등록 기기).
  3. 매칭되면 ip/hostname(COALESCE)/last_seen_at만 갱신하고
     device_type/display_name은 건드리지 않는다(사용자 지정값 보존).
  4. 매칭 안 되면 새 row를 INSERT한다.
"""

from __future__ import annotations

import pytest

from .conftest import auth_headers
from generated.shared import db as data_db
from generated.shared.models import DeviceType

pytestmark = pytest.mark.asyncio


async def _upsert(conn, home_id, ip, mac, hostname, device_type) -> int:
    async with data_db.transaction(conn):
        return await data_db.upsert_device(conn, home_id, ip, mac, hostname, device_type)


class TestCase1_ManualRegistrationThenFirstScanMatch:
    """수동 등록(MAC 미상) 후 최초 스캔 결과가 같은 IP로 도착하면 새 row가
    아니라 기존 row를 갱신해야 한다."""

    async def test_scan_result_merges_into_manually_registered_device(
        self, client, signed_up_user, home, conn
    ):
        # 1. 수동 등록: IP=192.168.3.10, display_name="내카메라", device_type="cctv", mac 없음.
        resp = await client.post(
            f"/api/homes/{home['id']}/devices",
            json={
                "ip": "192.168.3.10",
                "device_type": "cctv",
                "display_name": "내카메라",
            },
            headers=auth_headers(signed_up_user["token"]),
        )
        assert resp.status_code == 201, resp.text
        manual_device = resp.json()
        assert manual_device["mac"] is None
        assert manual_device["device_type"] == "cctv"
        assert manual_device["display_name"] == "내카메라"

        # 2. 같은 기기에 대한 스캔 결과가 도착했다고 가정하고 upsert_device를 직접 호출.
        scanned_id = await _upsert(
            conn,
            home["id"],
            ip="192.168.3.10",
            mac="AA:BB:CC:DD:EE:FF",
            hostname="camera",
            device_type=DeviceType.CCTV,
        )

        # 3. 새 row가 생기지 않고 기존 device_id가 그대로 반환됨.
        assert scanned_id == manual_device["id"], (
            "스캔 결과가 새 device row를 만들었다 — 수동 등록 기기와 매칭/병합되지 않음"
        )

        # 그 기기의 mac이 채워지고, display_name/device_type은 그대로 유지됨.
        row = await data_db.get_device(conn, scanned_id)
        assert row["mac"] == "AA:BB:CC:DD:EE:FF"
        assert row["display_name"] == "내카메라"
        assert row["device_type"] == "cctv"

        # 여전히 이 home의 device 목록에는 1개만 존재한다(중복 생성 안 됨).
        list_resp = await client.get(
            f"/api/homes/{home['id']}/devices", headers=auth_headers(signed_up_user["token"])
        )
        assert list_resp.status_code == 200
        assert len(list_resp.json()) == 1


class TestCase2_SameMacDifferentIpStillSameDevice:
    """MAC이 이미 알려진 기기는 IP가 바뀌어도(DHCP 재할당 등) 동일 기기로
    인식돼야 한다."""

    async def test_ip_change_with_same_mac_updates_existing_device(self, conn, home):
        first_id = await _upsert(
            conn,
            home["id"],
            ip="192.168.3.10",
            mac="AA:BB:CC:DD:EE:FF",
            hostname="camera",
            device_type=DeviceType.CCTV,
        )

        second_id = await _upsert(
            conn,
            home["id"],
            ip="192.168.3.25",
            mac="AA:BB:CC:DD:EE:FF",
            hostname="camera",
            device_type=DeviceType.CCTV,
        )

        assert second_id == first_id, "같은 mac인데 ip가 바뀌자 별개 device로 새로 생성됨"

        row = await data_db.get_device(conn, first_id)
        assert row["ip"] == "192.168.3.25"
        assert row["mac"] == "AA:BB:CC:DD:EE:FF"


class TestCase3_SameIpDifferentMacIsSeparateDevice:
    """같은 IP라도 MAC이 다르면(예: 기존 기기 자리에 새 기기가 물리적으로
    교체) 별개 기기로 취급해야 하고, 기존 기기의 데이터를 덮어써서는 안
    된다."""

    async def test_different_mac_same_ip_creates_new_device_without_overwriting_existing(
        self, conn, home
    ):
        device_a_id = await _upsert(
            conn,
            home["id"],
            ip="192.168.3.10",
            mac="AA:AA:AA:AA:AA:AA",
            hostname="device-a",
            device_type=DeviceType.CCTV,
        )

        device_b_id = await _upsert(
            conn,
            home["id"],
            ip="192.168.3.10",
            mac="BB:BB:BB:BB:BB:BB",
            hostname="device-b",
            device_type=DeviceType.SMART_PLUG,
        )

        assert device_b_id != device_a_id, (
            "다른 mac인데 같은 ip라는 이유로 기존 device row가 재사용됨 "
            "(서로 다른 물리 기기가 하나로 잘못 병합될 위험)"
        )

        # 기존 기기 A의 데이터(ip/mac/hostname)는 device B의 upsert로 변경되지 않아야 한다.
        row_a = await data_db.get_device(conn, device_a_id)
        assert row_a["ip"] == "192.168.3.10"
        assert row_a["mac"] == "AA:AA:AA:AA:AA:AA"
        assert row_a["hostname"] == "device-a"

        row_b = await data_db.get_device(conn, device_b_id)
        assert row_b["ip"] == "192.168.3.10"
        assert row_b["mac"] == "BB:BB:BB:BB:BB:BB"


class TestCase4_UserSuppliedNameAndTypeSurviveRescan:
    """사용자가 수동으로 지정한 display_name/device_type은 이후 스캔
    결과(hostname 등)가 들어와도 덮어써지지 않아야 한다."""

    async def test_display_name_and_device_type_preserved_after_scan_hostname_update(
        self, client, signed_up_user, home, conn
    ):
        resp = await client.post(
            f"/api/homes/{home['id']}/devices",
            json={
                "ip": "192.168.3.11",
                "device_type": "cctv",
                "display_name": "내카메라",
            },
            headers=auth_headers(signed_up_user["token"]),
        )
        assert resp.status_code == 201, resp.text
        manual_device = resp.json()

        # 스캔 결과: hostname="Tapo_C200"과 (스캐너가 추정한) 다른 device_type이
        # 들어와도, ip 매칭(mac IS NULL) 경로에서는 device_type이 갱신되지 않는다.
        scanned_id = await _upsert(
            conn,
            home["id"],
            ip="192.168.3.11",
            mac=None,
            hostname="Tapo_C200",
            device_type=DeviceType.UNKNOWN,
        )
        assert scanned_id == manual_device["id"]

        row = await data_db.get_device(conn, scanned_id)
        assert row["display_name"] == "내카메라"
        assert row["device_type"] == "cctv"
        assert row["hostname"] == "Tapo_C200"
