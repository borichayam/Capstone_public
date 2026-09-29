"""SafeHome 암호화 백업/복구 (data Agent).

이 파일은 소스코드이며 `generated/shared/`(GitHub push 대상)에 둔다. 이 파일이
만드는 실제 백업 산출물(암호화된 DB dump)은 리포지토리 바깥의 별도 경로
(기본값: 리포지토리 최상위 `backups/`)에 쓰고, `.gitignore`에 등록해 git
히스토리에 영구히 남지 않게 한다 — 암호화됐어도 예외를 두지 않는다
(data.md 7번 섹션, CLAUDE.md 10번 섹션 절대 금지 6번, github_backup.md 6번 섹션).

암호화 키는 `BACKUP_ENCRYPTION_KEY` 환경변수로만 받으며 코드에 하드코딩하지
않는다. 이 키는 `cryptography.fernet.Fernet`이 요구하는 32바이트를 URL-safe
base64로 인코딩한 값이어야 한다(`Fernet.generate_key()`로 생성). plan.md의
환경변수 섹션에 `BACKUP_ENCRYPTION_KEY`가 등록되어 있는지는 data Agent가
확인할 사항이며, 등록되어 있지 않다면(현재 상태) planner/Orchestrator에게
추가를 보고한다 — data가 plan.md를 직접 수정하지 않는다.

운영 DB는 항상 암호화된 형태로만 백업한다. 평문 `.db`/SQL dump는 백업
과정에서 잠시도 디스크에 남기지 않도록, 임시 평문 스냅샷은 암호화 직후
(성공/실패 여부와 무관하게) 즉시 삭제한다.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

import aiosqlite
from cryptography.fernet import Fernet, InvalidToken

from .db import DEFAULT_DB_PATH

DEFAULT_BACKUP_DIR = os.environ.get("SAFEHOME_BACKUP_DIR", "backups")
_ENV_KEY_NAME = "BACKUP_ENCRYPTION_KEY"


class BackupError(Exception):
    """백업/복구 실패(키 누락, 복호화 실패, 손상된 파일 등)."""


def _get_fernet() -> Fernet:
    """BACKUP_ENCRYPTION_KEY 환경변수에서 키를 읽는다. 하드코딩된 키는 없다.

    실제 값이나 예시처럼 보이는 값은 이 파일 어디에도 적지 않는다
    (data.md 8번 섹션) — 반드시 배포 환경에서 주입해야 한다.
    """
    key = os.environ.get(_ENV_KEY_NAME)
    if not key:
        raise BackupError(
            f"{_ENV_KEY_NAME} environment variable is not set — cannot encrypt/decrypt backups"
        )
    try:
        return Fernet(key.encode("utf-8") if isinstance(key, str) else key)
    except (ValueError, TypeError) as exc:
        raise BackupError(
            f"{_ENV_KEY_NAME} is not a valid Fernet key "
            "(expected urlsafe-base64-encoded 32 bytes, e.g. from Fernet.generate_key())"
        ) from exc


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


async def _sqlite_snapshot(source_db_path: str, dest_plain_path: Path) -> None:
    """sqlite backup API로 일관된 스냅샷을 뜬다(파일을 그냥 복사하지 않음 —
    쓰기 도중인 DB를 복사하면 손상될 수 있다)."""
    src_conn = await aiosqlite.connect(source_db_path)
    try:
        dst_conn = await aiosqlite.connect(str(dest_plain_path))
        try:
            await src_conn.backup(dst_conn)
        finally:
            await dst_conn.close()
    finally:
        await src_conn.close()


async def create_encrypted_backup(
    source_db_path: str = DEFAULT_DB_PATH,
    backup_dir: str = DEFAULT_BACKUP_DIR,
    label: str | None = None,
) -> Path:
    """운영 DB를 암호화된 형태로 백업한다.

    Args:
        source_db_path: 백업할 SQLite DB 경로.
        backup_dir: 암호화된 백업을 쓸 디렉터리(리포지토리 바깥/`.gitignore`
            등록 경로여야 한다 — `generated/shared/` 안에 쓰지 않는다).
        label: 파일명에 붙일 선택적 라벨(예: "pre_restore").

    Returns:
        생성된 암호화 백업 파일 경로.
    """
    if not Path(source_db_path).exists():
        raise BackupError(f"source DB not found: {source_db_path}")

    fernet = _get_fernet()
    backup_dir_path = Path(backup_dir)
    backup_dir_path.mkdir(parents=True, exist_ok=True)

    timestamp = _timestamp()
    suffix = f"_{label}" if label else ""
    tmp_plain_path = backup_dir_path / f".tmp_snapshot_{timestamp}{suffix}.db"
    encrypted_path = backup_dir_path / f"safehome_backup_{timestamp}{suffix}.db.enc"

    try:
        await _sqlite_snapshot(source_db_path, tmp_plain_path)
        plaintext = tmp_plain_path.read_bytes()
        encrypted = fernet.encrypt(plaintext)
        encrypted_path.write_bytes(encrypted)
    finally:
        # 평문 스냅샷은 성공/실패와 무관하게 즉시 제거한다.
        tmp_plain_path.unlink(missing_ok=True)

    return encrypted_path


async def restore_encrypted_backup(
    encrypted_backup_path: str,
    target_db_path: str = DEFAULT_DB_PATH,
    backup_dir: str = DEFAULT_BACKUP_DIR,
) -> Path | None:
    """암호화된 백업을 복구한다.

    복구 전 현재 대상 DB가 존재하면 먼저 그 DB를 별도로 암호화 백업해
    실패 시 되돌릴 수 있게 한다(data.md 7번 섹션).

    Returns:
        복구 직전에 만든 사전 백업 파일 경로(대상 DB가 이미 없었다면 None).
    """
    encrypted_path = Path(encrypted_backup_path)
    if not encrypted_path.exists():
        raise BackupError(f"encrypted backup not found: {encrypted_backup_path}")

    fernet = _get_fernet()
    try:
        plaintext = fernet.decrypt(encrypted_path.read_bytes())
    except InvalidToken as exc:
        raise BackupError(
            "failed to decrypt backup — wrong BACKUP_ENCRYPTION_KEY or corrupted file"
        ) from exc

    target_path = Path(target_db_path)
    pre_restore_backup_path: Path | None = None
    if target_path.exists():
        pre_restore_backup_path = await create_encrypted_backup(
            source_db_path=str(target_path),
            backup_dir=backup_dir,
            label="pre_restore",
        )

    tmp_restore_path = target_path.with_name(target_path.name + ".restoring")
    try:
        tmp_restore_path.write_bytes(plaintext)
        # 유효한 SQLite DB인지 검증 후에만 실제 대상 경로로 교체한다.
        check_conn = await aiosqlite.connect(str(tmp_restore_path))
        try:
            await check_conn.execute("PRAGMA integrity_check")
        finally:
            await check_conn.close()
        os.replace(tmp_restore_path, target_path)
    except Exception as exc:
        tmp_restore_path.unlink(missing_ok=True)
        raise BackupError(f"restore failed, target DB left untouched: {exc}") from exc

    return pre_restore_backup_path


def list_backups(backup_dir: str = DEFAULT_BACKUP_DIR) -> list[Path]:
    """백업 디렉터리의 암호화 백업 파일 목록(최신순)을 반환한다."""
    backup_dir_path = Path(backup_dir)
    if not backup_dir_path.exists():
        return []
    return sorted(
        backup_dir_path.glob("safehome_backup_*.db.enc"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
