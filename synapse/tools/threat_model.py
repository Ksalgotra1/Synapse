"""Shared mission threat-model store and read/save/amend agent tools."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from synapse.report.writer import atomic_write_json
from synapse.tools.nullish import clean_optional


if TYPE_CHECKING:
    from collections.abc import Mapping


class ThreatModelStore:
    """Thread-safe shared threat-model store at ``<run_dir>/state/threat_models.json``."""

    def __init__(self, run_dir: Path | str) -> None:
        self.path = Path(run_dir) / "state" / "threat_models.json"
        self._lock = threading.RLock()
        self._models: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._models = {
                    str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)
                }
        except ValueError:
            self._models = {}

    @staticmethod
    def _normalize_target(target: str) -> str:
        cleaned = str(target or "").strip()
        if not cleaned:
            raise ValueError("Target identifier cannot be empty.")
        return cleaned

    def get(self, target: str) -> dict[str, Any] | None:
        """Return threat model entry for *target*, or ``None`` when not yet saved."""
        key = self._normalize_target(target)
        with self._lock:
            entry = self._models.get(key)
            return dict(entry) if entry is not None else None

    def all_models(self) -> dict[str, dict[str, Any]]:
        """Return shallow copies of all threat models keyed by target."""
        with self._lock:
            return {k: dict(v) for k, v in self._models.items()}

    def save(
        self,
        target: str,
        content: str,
        *,
        agent_id: str,
        agent_name: str,
        role: str,
    ) -> tuple[dict[str, Any], int]:
        """Save or replace the main threat model body and clear folded amendments."""
        key = self._normalize_target(target)
        body = str(content or "").strip()
        if not body:
            raise ValueError("Threat model content cannot be empty.")

        now = datetime.now(UTC).isoformat()
        with self._lock:
            existing = self._models.get(key)
            cleared_amendments = len(existing.get("amendments") or []) if existing else 0
            next_revision = int((existing or {}).get("revision") or 0) + 1
            entry: dict[str, Any] = {
                "target": key,
                "revision": next_revision,
                "content": body,
                "created_at": (existing or {}).get("created_at") or now,
                "updated_at": now,
                "updated_by": {
                    "agent_id": agent_id,
                    "agent_name": agent_name,
                    "role": role,
                },
                "amendments": [],
            }
            self._models[key] = entry
            atomic_write_json(self.path, self._models)
            return dict(entry), cleared_amendments

    def amend(
        self,
        target: str,
        addendum: str,
        *,
        agent_id: str,
        agent_name: str,
        role: str,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Append an attributed amendment to *target* without overwriting the body."""
        key = self._normalize_target(target)
        note = str(addendum or "").strip()
        if not note:
            raise ValueError("Threat model addendum cannot be empty.")

        now = datetime.now(UTC).isoformat()
        amendment = {
            "amendment_id": f"amend-{uuid.uuid4().hex[:8]}",
            "author_agent_id": agent_id,
            "author_agent_name": agent_name,
            "author_role": role,
            "addendum": note,
            "created_at": now,
        }
        with self._lock:
            existing = self._models.get(key)
            if existing is None:
                existing = {
                    "target": key,
                    "revision": 1,
                    "content": "",
                    "created_at": now,
                    "updated_at": now,
                    "updated_by": {
                        "agent_id": agent_id,
                        "agent_name": agent_name,
                        "role": role,
                    },
                    "amendments": [],
                }
                self._models[key] = existing
            amendments = list(existing.get("amendments") or [])
            amendments.append(amendment)
            existing["amendments"] = amendments
            existing["updated_at"] = now
            atomic_write_json(self.path, self._models)
            return dict(existing), dict(amendment)


def _ctx_meta(ctx: RunContextWrapper[Any]) -> tuple[dict[str, Any], str, str, str]:
    inner: Mapping[str, Any] = ctx.context if isinstance(ctx.context, dict) else {}
    return (
        dict(inner),
        str(inner.get("agent_id") or "agent"),
        str(inner.get("agent_name") or "SYNAPSE"),
        str(inner.get("role") or "BREACH"),
    )


def _get_store(ctx: RunContextWrapper[Any]) -> ThreatModelStore:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    store = inner.get("threat_model_store")
    if isinstance(store, ThreatModelStore):
        return store
    cached = inner.get("_cached_threat_model_store")
    if isinstance(cached, ThreatModelStore):
        return cached
    run_dir = Path(str(inner.get("run_dir") or "."))
    created = ThreatModelStore(run_dir)
    if isinstance(ctx.context, dict):
        ctx.context["_cached_threat_model_store"] = created
    return created


@function_tool
def get_threat_model(ctx: RunContextWrapper[Any], target: str) -> str:
    """Retrieve the shared threat model and any pending amendments for a target."""
    cleaned_target = clean_optional(target)
    if not cleaned_target:
        return json.dumps({"success": False, "error": "target is required."})
    store = _get_store(ctx)
    entry = store.get(cleaned_target)
    if entry is None:
        return json.dumps(
            {
                "success": True,
                "exists": False,
                "target": cleaned_target,
                "content": "",
                "amendments": [],
            },
            ensure_ascii=False,
        )
    return json.dumps({"success": True, "exists": True, **entry}, ensure_ascii=False)


@function_tool
def save_threat_model(ctx: RunContextWrapper[Any], target: str, content: str) -> str:
    """Create or replace the shared threat model for *target*, clearing folded amendments."""
    _, agent_id, agent_name, role = _ctx_meta(ctx)
    store = _get_store(ctx)
    try:
        entry, cleared = store.save(
            target,
            content,
            agent_id=agent_id,
            agent_name=agent_name,
            role=role,
        )
    except ValueError as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
    return json.dumps(
        {
            "success": True,
            "target": entry["target"],
            "cleared_amendments": cleared,
            "updated_at": entry["updated_at"],
        },
        ensure_ascii=False,
    )


@function_tool
def amend_threat_model(ctx: RunContextWrapper[Any], target: str, addendum: str) -> str:
    """Append an attributed addendum to *target* without overwriting the core threat model."""
    _, agent_id, agent_name, role = _ctx_meta(ctx)
    store = _get_store(ctx)
    try:
        entry, amendment = store.amend(
            target,
            addendum,
            agent_id=agent_id,
            agent_name=agent_name,
            role=role,
        )
    except ValueError as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
    return json.dumps(
        {
            "success": True,
            "target": entry["target"],
            "amendment_id": amendment["amendment_id"],
            "total_amendments": len(entry["amendments"]),
        },
        ensure_ascii=False,
    )


THREAT_MODEL_TOOLS = [get_threat_model, save_threat_model, amend_threat_model]

__all__ = [
    "THREAT_MODEL_TOOLS",
    "ThreatModelStore",
    "amend_threat_model",
    "get_threat_model",
    "save_threat_model",
]
