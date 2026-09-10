"""검증된 기기 유형별(DeviceType) 안내 — guide.md 7번 섹션.

여기 담는 문장은 "이 유형의 기기가 보통 어떻게 관리되는가"에 대한 일반적으로
알려진 사실(예: IP 카메라는 보통 제조사 전용 앱으로 관리된다)만 담는다.
특정 제조사/모델의 실제 메뉴 이름이나 화면 경로(예: "설정 -> 보안 -> TLS ->
TLS 1.2 선택")는 검증할 방법이 없으므로 만들어내지 않는다(guide.md 7번 섹션
금지 사항). vendor/model이 주어져도 그 값 자체를 문장에 인용만 할 뿐, 그
vendor에 특화된 메뉴 경로를 지어내지 않는다.

더 구체적인 안내가 필요하면 사용자는 chatbot을 이용한다(guide.md 7번 섹션).
"""

from __future__ import annotations

from generated.shared.models import DeviceType

_NOTES: dict[DeviceType, str] = {
    DeviceType.ROUTER: (
        "공유기(라우터)는 보통 웹 브라우저에서 제조사가 안내하는 관리자 주소로 접속해 "
        "로그인한 뒤 설정을 확인합니다. 관리자 접속 주소와 초기 비밀번호는 기기 하단 "
        "스티커나 사용자 설명서에 표시되어 있는 경우가 많습니다."
    ),
    DeviceType.CCTV: (
        "IP 카메라/CCTV는 보통 제조사 전용 모바일 앱이나 웹 뷰어로 관리합니다. 앱에서 "
        "기기를 선택한 뒤 '설정' 또는 '기기 정보' 계열 메뉴에서 업데이트와 보안 관련 "
        "옵션을 확인할 수 있습니다."
    ),
    DeviceType.SMART_SPEAKER: (
        "스마트 스피커는 보통 제조사 전용 컴패니언 앱에서 기기를 선택한 뒤 설정 메뉴로 "
        "소프트웨어 업데이트와 계정 보안 옵션을 확인합니다."
    ),
    DeviceType.SMART_PLUG: (
        "스마트 플러그는 보통 제조사 전용 앱에서 기기를 선택한 뒤 설정 메뉴로 펌웨어 "
        "업데이트 여부를 확인합니다."
    ),
    DeviceType.SMART_APPLIANCE: (
        "스마트 가전은 보통 제조사 전용 앱이나 가전 자체의 디스플레이 메뉴에서 네트워크/"
        "보안 관련 설정을 확인합니다."
    ),
    DeviceType.UNKNOWN: None,
}

_SUFFIX = "정확한 메뉴 이름과 위치는 기기마다 다를 수 있으니 제조사 공식 문서를 함께 확인하세요."


def note_for(device_type: str | DeviceType | None, device_vendor: str | None) -> str | None:
    """검증된 정보가 있는 DeviceType에 한해서만 일반적인 관리 방법 안내를 반환한다.

    device_vendor는 문장에 그대로 인용만 할 뿐, vendor별 메뉴 경로를 만들어내지 않는다.
    매칭되는 DeviceType이 없거나 UNKNOWN이면 None을 반환한다 — 호출부(action_plan.py)는
    이 경우 별도 기기별 스텝을 추가하지 않는다(guide.md 7번 섹션 Generic 원칙).
    """
    if device_type is None:
        return None
    try:
        dt = device_type if isinstance(device_type, DeviceType) else DeviceType(device_type)
    except ValueError:
        return None
    base = _NOTES.get(dt)
    if not base:
        return None
    if device_vendor:
        base = f"({device_vendor} 기기 기준으로도 일반적으로 이렇게 관리됩니다.) {base}"
    return f"{base} {_SUFFIX}"
