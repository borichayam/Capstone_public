"""SafeHome shared domain layer (data Agent).

이 패키지는 SafeHome의 유일한 Domain Model 정의처(models.py)와 DB 계층
(db.py, schema.sql)과 암호화 백업(backup.py)을 담는다.

다른 Agent(backend_api, rpi_scanner, analysis, guide, chatbot, frontend)는
여기 정의된 dataclass/Enum을 재정의하지 않고 import해서 사용한다.
rpi_scanner만 예외로, RPi 별도 호스트에 배포되므로 이 패키지를 import하지
않고 JSON/HTTP 계약으로만 통신한다(CLAUDE.md 5번 섹션).
"""
