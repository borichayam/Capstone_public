"""SafeHome RPi Scanner Agent.

이 패키지는 라즈베리파이(별도 호스트)에 배포되는 코드다. Backend의 스캔
트리거를 수신하고(agent_server.py) 실제 nmap 기반 네트워크 탐색을
수행한다(scanner.py). 판단(CVE 매칭, 위험도 계산, 가이드, LLM)은 전혀
하지 않는다 — 관측만 한다.

CLAUDE.md 5번 섹션: rpi_scanner는 generated/shared/, generated/api/의
Python 코드를 import하지 않는다(별도 호스트라 애초에 import가 불가능해야
정상). 이 패키지의 어떤 모듈도 그쪽을 import하지 않는다.
"""
