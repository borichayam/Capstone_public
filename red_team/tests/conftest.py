"""Red Team 테스트 전용 설정.

`generated`를 import 하기 전에 테스트 전용 환경 변수를 먼저 세팅해야 한다
(generated.api.dependencies/db 가 import 시점에 env 를 읽는다 — conftest 와 동일
제약). red_team.config.ensure_test_env 가 이를 idempotent 하게 처리하고, 이미
다른 conftest 가 SAFEHOME_DB_PATH 를 잡아 뒀으면 존중한다.
"""

from __future__ import annotations

import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from red_team.config import ensure_test_env  # noqa: E402

ensure_test_env()
