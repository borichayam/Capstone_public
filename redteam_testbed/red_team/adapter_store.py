"""Versioned local storage for generated adapter specifications."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .adapter_specs import AdapterSpec

DEFAULT_ADAPTER_DIR = Path(__file__).resolve().parent / "generated_adapters"
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")


def _assert_secret_free(value: Any) -> None:
    """Reject obvious credential material while allowing symbolic capability names."""
    if isinstance(value, dict):
        for key, item in value.items():
            normalized = str(key).lower().replace("-", "_")
            if normalized in {"password", "api_key", "jwt_secret", "private_key",
                              "wifi_key", "rpi_token", "authorization"}:
                raise ValueError(f"adapter specs cannot persist credential field: {key}")
            _assert_secret_free(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_secret_free(item)
    elif isinstance(value, str) and (_PRIVATE_KEY.search(value) or _JWT.search(value)):
        raise ValueError("adapter specs cannot persist credential material")


def save_adapter_spec(spec: AdapterSpec, directory: Path = DEFAULT_ADAPTER_DIR) -> Path:
    data = spec.to_dict()
    _assert_secret_free(data)
    directory.mkdir(parents=True, exist_ok=True)
    destination = directory / f"{spec.candidate_id}.json"
    temporary = directory / f".{spec.candidate_id}.tmp"
    temporary.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    temporary.replace(destination)
    return destination


def load_adapter_spec(path: Path) -> AdapterSpec:
    data = json.loads(path.read_text(encoding="utf-8"))
    _assert_secret_free(data)
    return AdapterSpec.from_dict(data)


def load_adapter_specs(directory: Path = DEFAULT_ADAPTER_DIR) -> dict[str, AdapterSpec]:
    if not directory.exists():
        return {}
    specs: dict[str, AdapterSpec] = {}
    for path in sorted(directory.glob("RTC-*.json")):
        spec = load_adapter_spec(path)
        if spec.candidate_id in specs:
            raise ValueError(f"duplicate generated adapter: {spec.candidate_id}")
        specs[spec.candidate_id] = spec
    return specs
