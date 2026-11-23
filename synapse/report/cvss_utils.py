"""Deterministic CVSS v3.1 vector builder and severity mapper."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal

import cvss
from pydantic import BaseModel, field_validator


if TYPE_CHECKING:
    from collections.abc import Mapping


SeverityLevel = Literal["critical", "high", "medium", "low", "info"]

_AV_MAP = {
    "N": "N",
    "NETWORK": "N",
    "A": "A",
    "ADJACENT": "A",
    "L": "L",
    "LOCAL": "L",
    "P": "P",
    "PHYSICAL": "P",
}
_AC_MAP = {"L": "L", "LOW": "L", "H": "H", "HIGH": "H"}
_PR_MAP = {"N": "N", "NONE": "N", "L": "L", "LOW": "L", "H": "H", "HIGH": "H"}
_UI_MAP = {"N": "N", "NONE": "N", "R": "R", "REQUIRED": "R"}
_SCOPE_MAP = {"U": "U", "UNCHANGED": "U", "C": "C", "CHANGED": "C"}
_CIA_MAP = {"N": "N", "NONE": "N", "L": "L", "LOW": "L", "H": "H", "HIGH": "H"}


def _map_metric(raw: object, mapping: dict[str, str], field_name: str) -> str:
    token = str(raw).strip().upper()
    if token in mapping:
        return mapping[token]
    allowed = ", ".join(sorted(set(mapping.values())))
    raise ValueError(f"Invalid CVSS metric {field_name}={raw!r}; expected one of: {allowed}")


class CvssBreakdown(BaseModel):
    """Structured eight-metric CVSS v3.1 base vector breakdown."""

    attack_vector: Literal["N", "A", "L", "P"]
    attack_complexity: Literal["L", "H"]
    privileges_required: Literal["N", "L", "H"]
    user_interaction: Literal["N", "R"]
    scope: Literal["U", "C"]
    confidentiality: Literal["N", "L", "H"]
    integrity: Literal["N", "L", "H"]
    availability: Literal["N", "L", "H"]

    @field_validator("attack_vector", mode="before")
    @classmethod
    def _val_av(cls, v: object) -> str:
        return _map_metric(v, _AV_MAP, "attack_vector")

    @field_validator("attack_complexity", mode="before")
    @classmethod
    def _val_ac(cls, v: object) -> str:
        return _map_metric(v, _AC_MAP, "attack_complexity")

    @field_validator("privileges_required", mode="before")
    @classmethod
    def _val_pr(cls, v: object) -> str:
        return _map_metric(v, _PR_MAP, "privileges_required")

    @field_validator("user_interaction", mode="before")
    @classmethod
    def _val_ui(cls, v: object) -> str:
        return _map_metric(v, _UI_MAP, "user_interaction")

    @field_validator("scope", mode="before")
    @classmethod
    def _val_s(cls, v: object) -> str:
        return _map_metric(v, _SCOPE_MAP, "scope")

    @field_validator("confidentiality", "integrity", "availability", mode="before")
    @classmethod
    def _val_cia(cls, v: object, info: Any) -> str:
        return _map_metric(v, _CIA_MAP, str(info.field_name))


def score_to_severity(score: float) -> SeverityLevel:
    """Map numeric CVSS 3.1 base score onto canonical severity bucket."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def compute_cvss31(
    breakdown: CvssBreakdown | Mapping[str, Any],
) -> tuple[float, SeverityLevel, str]:
    """Return ``(base_score, severity, clean_vector)`` for *breakdown*."""
    model = (
        breakdown
        if isinstance(breakdown, CvssBreakdown)
        else CvssBreakdown.model_validate(dict(breakdown))
    )
    vector = (
        f"CVSS:3.1/AV:{model.attack_vector}/AC:{model.attack_complexity}"
        f"/PR:{model.privileges_required}/UI:{model.user_interaction}/S:{model.scope}"
        f"/C:{model.confidentiality}/I:{model.integrity}/A:{model.availability}"
    )
    parsed = cvss.CVSS3(vector)
    score = float(parsed.base_score)
    return score, score_to_severity(score), str(parsed.clean_vector())


__all__ = ["CvssBreakdown", "SeverityLevel", "compute_cvss31", "score_to_severity"]
