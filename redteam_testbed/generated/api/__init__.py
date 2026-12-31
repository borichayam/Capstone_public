"""SafeHome Backend API package (backend_api Agent).

REST API, HTTP DTO(schemas.py), 인증/세션/권한, Scan lifecycle, 그리고
Frontend / RPi / analysis / guide / chatbot 사이의 호출과 전달을 담당한다.

이 패키지는 네트워크를 직접 스캔하거나 Risk를 직접 계산하지 않는다
(CLAUDE.md 4번 섹션 backend_api 책임 경계).
"""
