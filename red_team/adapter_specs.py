"""Serializable contract for automatically generated red-team adapter plans.

The contract contains symbolic fixture and request instructions only.  It never
contains credentials, request bodies, database rows, or captured responses.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


GENERATION_STATUSES = {"GENERATED", "DEFERRED", "REJECTED"}


@dataclass(frozen=True)
class AdapterSpec:
    schema_version: int
    candidate_id: str
    method: str
    path: str
    route_fingerprint: str
    source_fingerprint: str
    source: dict[str, Any]
    family: str | None
    template_id: str | None = None
    fixture_capabilities: list[str] = field(default_factory=list)
    positive_control: dict[str, Any] = field(default_factory=dict)
    attack: dict[str, Any] = field(default_factory=dict)
    observers: list[Any] = field(default_factory=list)
    validator: str | None = None
    mocks: list[Any] = field(default_factory=list)
    response_contract: dict[str, Any] = field(default_factory=dict)
    safety: dict[str, Any] = field(default_factory=dict)
    generation_status: str = "DEFERRED"
    generation_reason: str = ""

    def validate(self) -> None:
        if self.schema_version != 1:
            raise ValueError("unsupported adapter spec schema")
        if self.generation_status not in GENERATION_STATUSES:
            raise ValueError("invalid adapter generation status")
        if not self.candidate_id.startswith("RTC-"):
            raise ValueError("invalid candidate ID")
        if not self.method or not self.path.startswith("/"):
            raise ValueError("invalid target")
        if not self.route_fingerprint or not self.source_fingerprint:
            raise ValueError("adapter spec requires route and source fingerprints")
        if self.generation_status == "GENERATED":
            required = (self.family, self.fixture_capabilities, self.positive_control,
                        self.attack, self.observers, self.validator)
            if not all(required):
                raise ValueError("generated adapter spec is incomplete")
        elif not self.generation_reason:
            raise ValueError("non-generated adapter spec requires a reason")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return asdict(self)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "AdapterSpec":
        spec = cls(**value)
        spec.validate()
        return spec

