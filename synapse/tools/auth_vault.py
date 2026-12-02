"""Shared principal auth vault with secret-masked summaries and differential Caido replay."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents import RunContextWrapper, function_tool

from synapse.report.writer import atomic_write_json
from synapse.tools.nullish import clean_optional
from synapse.tools.output_store import bound_and_store
from synapse.tools.proxy import caido_api
from synapse.tools.proxy.tools import replay_request_via_ctx


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable


_SENSITIVE_HEADER_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-csrf-token",
        "cookie",
        "set-cookie",
    }
)


def _mask_secret(raw: str) -> str:
    text = str(raw or "").strip()
    if len(text) <= 8:
        return "***"
    scheme, sep, rest = text.partition(" ")
    if sep and scheme.lower() in ("bearer", "basic", "token") and len(rest) > 8:
        return f"{scheme} {rest[:4]}...{rest[-4:]}"
    return f"{text[:4]}...{text[-4:]}"


def _mask_headers(headers: dict[str, str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in _SENSITIVE_HEADER_KEYS or "token" in k.lower() or "secret" in k.lower():
            out[k] = _mask_secret(v)
        else:
            out[k] = v
    return out


class AuthVaultStore:
    """Thread-safe principal credential store at ``<run_dir>/state/auth_vault.json``."""

    def __init__(self, run_dir: Path) -> None:
        self.path = run_dir / "state" / "auth_vault.json"
        self._lock = threading.Lock()
        self._principals: dict[str, dict[str, Any]] = {}
        self._load_if_present()

    def _load_if_present(self) -> None:
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if isinstance(raw, dict):
            self._principals = {
                str(k): dict(v)
                for k, v in raw.items()
                if isinstance(k, str) and isinstance(v, dict)
            }

    def register(
        self,
        *,
        name: str,
        role_label: str,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        metadata: dict[str, Any] | None = None,
        agent_id: str = "agent",
    ) -> dict[str, Any]:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Principal name cannot be empty.")
        clean_headers = {
            str(k).strip(): str(v) for k, v in (headers or {}).items() if str(k).strip()
        }
        clean_cookies = {
            str(k).strip(): str(v) for k, v in (cookies or {}).items() if str(k).strip()
        }
        entry: dict[str, Any] = {
            "name": clean_name,
            "role_label": (role_label or "user").strip(),
            "headers": clean_headers,
            "cookies": clean_cookies,
            "metadata": dict(metadata or {}),
            "registered_by": agent_id,
            "updated_at": datetime.now(UTC).isoformat(),
        }
        with self._lock:
            self._principals[clean_name] = entry
            atomic_write_json(self.path, self._principals)
        return self._mask_entry(entry)

    def get_raw(self, name: str) -> dict[str, Any] | None:
        with self._lock:
            found = self._principals.get(name.strip())
            return dict(found) if found is not None else None

    def list_masked(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._mask_entry(entry) for entry in self._principals.values()]

    @staticmethod
    def _mask_entry(entry: dict[str, Any]) -> dict[str, Any]:
        return {
            "name": entry.get("name"),
            "role_label": entry.get("role_label"),
            "headers": _mask_headers(dict(entry.get("headers") or {})),
            "cookie_names": sorted((entry.get("cookies") or {}).keys()),
            "metadata": dict(entry.get("metadata") or {}),
            "registered_by": entry.get("registered_by"),
            "updated_at": entry.get("updated_at"),
        }


def _vault_store(ctx: RunContextWrapper[Any]) -> AuthVaultStore:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    existing = inner.get("auth_vault_store") or inner.get("_cached_auth_vault_store")
    if isinstance(existing, AuthVaultStore):
        return existing
    run_dir = Path(str(inner.get("run_dir") or "."))
    created = AuthVaultStore(run_dir)
    if isinstance(ctx.context, dict):
        ctx.context["_cached_auth_vault_store"] = created
    return created


def _extract_response_fingerprint(
    raw_resp: str | bytes | bytearray | None,
) -> tuple[int | None, int, str]:
    if not raw_resp:
        return None, 0, ""
    raw_bytes = (
        bytes(raw_resp)
        if isinstance(raw_resp, bytes | bytearray)
        else raw_resp.encode("utf-8", errors="replace")
    )
    parsed = caido_api.parse_raw_response(raw_bytes)
    if parsed is None:
        return None, len(raw_bytes), hashlib.sha256(raw_bytes).hexdigest()[:12]
    body = str(parsed.get("body") or "")
    digest = hashlib.sha256(body.encode("utf-8", errors="replace")).hexdigest()[:12]
    return int(parsed["status_code"]), int(parsed.get("length") or len(body)), digest


@function_tool(strict_mode=False)
def register_principal(
    ctx: RunContextWrapper[Any],
    name: str,
    role_label: str = "user",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
    metadata: dict[str, Any] | None = None,
) -> str:
    """Register or update an authenticated test principal cleanly for reuse & diff replay."""
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    agent_id = str(inner.get("agent_id") or "agent")
    try:
        masked = _vault_store(ctx).register(
            name=name,
            role_label=role_label,
            headers=headers,
            cookies=cookies,
            metadata=metadata,
            agent_id=agent_id,
        )
    except ValueError as exc:
        return json.dumps({"success": False, "error": str(exc)}, ensure_ascii=False)
    return json.dumps({"success": True, "principal": masked}, ensure_ascii=False)


@function_tool
def list_principals(ctx: RunContextWrapper[Any]) -> str:
    """List registered authentication principals with masked secret previews.

    Pass principal names directly to ``send_request(principal=...)`` or
    ``diff_replay(principal_names=[...])`` rather than copying masked previews.
    """
    principals = _vault_store(ctx).list_masked()
    return json.dumps(
        {
            "success": True,
            "count": len(principals),
            "principals": principals,
            "usage_hint": (
                "Pass principal names directly to send_request(principal='<name>') or "
                "diff_replay(principal_names=['<name>']); never copy masked token strings "
                "into headers."
            ),
        },
        ensure_ascii=False,
    )


def _build_replay_targets(
    vault: AuthVaultStore,
    principal_names: list[str] | None,
    include_unauthenticated: bool,
) -> tuple[list[tuple[str, str, dict[str, str], dict[str, str]]], str | None]:
    selected_names = (
        [n.strip() for n in principal_names if n.strip()]
        if principal_names
        else [str(p["name"]) for p in vault.list_masked()]
    )
    targets: list[tuple[str, str, dict[str, str], dict[str, str]]] = []
    if include_unauthenticated:
        targets.append(
            ("unauthenticated", "anonymous", {"Authorization": "", "Cookie": ""}, {})
        )
    for name in selected_names:
        entry = vault.get_raw(name)
        if entry is None:
            return [], f"Unknown principal in auth vault: {name!r}"
        targets.append(
            (
                name,
                str(entry.get("role_label") or "user"),
                dict(entry.get("headers") or {}),
                dict(entry.get("cookies") or {}),
            )
        )
    return targets, None


def _compute_diff_signals(rows: list[dict[str, Any]]) -> list[str]:
    non_unauth = [r for r in rows if r.get("principal") != "unauthenticated"]
    unauth = next((r for r in rows if r.get("principal") == "unauthenticated"), None)
    signals: list[str] = []
    if unauth and unauth.get("status") in (200, 201, 204):
        signals.append("unauthenticated_success")
    if len(non_unauth) >= 2:
        fps = {(r.get("status"), r.get("body_sha256_prefix")) for r in non_unauth}
        if len(fps) == 1 and next(iter(fps))[0] in (200, 201):
            signals.append("identical_cross_principal_2xx")
    return signals


@function_tool(timeout=90, strict_mode=False)
async def diff_replay(
    ctx: RunContextWrapper[Any],
    request_id: str,
    principal_names: list[str] | None = None,
    include_unauthenticated: bool = True,
) -> str:
    """Replay a Caido request across registered principals to expose auth differentials."""
    clean_id = clean_optional(request_id)
    if not clean_id:
        return json.dumps(
            {"success": False, "error": "request_id is required."}, ensure_ascii=False
        )

    vault = _vault_store(ctx)
    targets, target_err = _build_replay_targets(vault, principal_names, include_unauthenticated)
    if target_err is not None:
        return json.dumps({"success": False, "error": target_err}, ensure_ascii=False)

    inner = ctx.context if isinstance(ctx.context, dict) else {}
    replay_fn: Callable[..., Awaitable[dict[str, Any]]] | None = inner.get("auth_diff_replay_fn")
    rows: list[dict[str, Any]] = []
    for pname, prole, hdrs, cks in targets:
        mods: dict[str, Any] = {}
        if hdrs:
            mods["headers"] = hdrs
        if cks:
            mods["cookies"] = cks
        try:
            res = await (
                replay_fn(clean_id, modifications=mods)
                if replay_fn is not None
                else replay_request_via_ctx(ctx, clean_id, modifications=mods)
            )
        except Exception as exc:  # noqa: BLE001
            rows.append({"principal": pname, "role_label": prole, "error": str(exc)})
            continue

        status, body_len, body_sha = _extract_response_fingerprint(res.get("response_raw"))
        rows.append(
            {
                "principal": pname,
                "role_label": prole,
                "request_id": res.get("request_id"),
                "status": status if status is not None else res.get("status"),
                "body_length": body_len,
                "body_sha256_prefix": body_sha,
                "elapsed_ms": res.get("elapsed_ms"),
            }
        )

    serialized = json.dumps(
        {
            "success": True,
            "source_request_id": clean_id,
            "matrix": rows,
            "differential_signals": _compute_diff_signals(rows),
        },
        ensure_ascii=False,
    )
    return await bound_and_store(serialized, max_lines=250, max_bytes=16_384)


AUTH_VAULT_TOOLS = [register_principal, list_principals, diff_replay]

__all__ = [
    "AUTH_VAULT_TOOLS",
    "AuthVaultStore",
    "diff_replay",
    "list_principals",
    "register_principal",
]
