"""Shared mission target intake, staging cleanup, cold remounts, and run discovery."""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from synapse.remediation.github_auth import parse_github_remote, resolve_github_access_token
from synapse.runtime.api_spec import fetch_postman_collection
from synapse.runtime.intake import (
    assign_workspace_subdirs,
    clone_repository,
    collect_local_sources,
    dedupe_local_targets,
    generate_run_name,
    infer_target_type,
    is_whitebox_scan,
    resolve_diff_scope_context,
    rewrite_localhost_targets,
    stage_api_specs,
    write_fetched_collection,
)


if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from synapse.config.settings import Settings


@dataclass(frozen=True)
class PreparedMissionTargets:
    """Resolved target intake metadata ready for sandbox provisioning and mission start."""

    run_id: str
    targets_info: list[dict[str, Any]]
    scope_targets: list[dict[str, Any]]
    local_sources: list[dict[str, Any]]
    persisted_mounts: list[dict[str, Any]]
    is_whitebox: bool
    is_diff_scoped: bool
    diff_text: str | None


def classify_targets(
    raw_targets: Sequence[str],
    *,
    cfg: Settings,
) -> list[dict[str, Any]]:
    """Infer target types, deduplicate local directories, and assign ``workspace_subdir``."""
    targets_info: list[dict[str, Any]] = []
    for raw in raw_targets:
        t_type, details = infer_target_type(raw, github_server_url=cfg.github.server_url)
        targets_info.append({"type": t_type, "original": raw, "details": details})
    deduped = dedupe_local_targets(targets_info)
    assign_workspace_subdirs(deduped)
    return deduped


def build_scope_targets(targets_info: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Build normalized target scope entries for prompts and ``run.json``."""
    scope_targets: list[dict[str, Any]] = []
    for target in targets_info:
        details = target.get("details") or {}
        t_type = str(target.get("type") or "local_code")
        if t_type == "web_application":
            original = details.get("target_url") or target["original"]
        elif t_type == "ip_address":
            original = details.get("target_ip") or target["original"]
        elif t_type == "api_spec":
            original = details.get("workspace_path") or target["original"]
        else:
            original = target["original"]
        scope_targets.append(
            {
                "type": t_type,
                "original": original,
                "workspace_subdir": details.get("workspace_subdir"),
            }
        )
    return scope_targets


def build_persisted_mounts(
    targets_info: Sequence[Mapping[str, Any]],
    local_sources: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Enrich mount metadata with source type and credential-clean repository URLs."""
    by_subdir: dict[str, Mapping[str, Any]] = {}
    for target in targets_info:
        details = target.get("details") or {}
        subdir = str(details.get("workspace_subdir") or "").strip()
        if subdir:
            by_subdir[subdir] = target
    enriched: list[dict[str, Any]] = []
    for src in local_sources:
        item = dict(src)
        subdir = str(item.get("workspace_subdir") or "").strip()
        t_info = by_subdir.get(subdir)
        if t_info is not None:
            item["source_type"] = t_info.get("type", "local_code")
            repo_url = (t_info.get("details") or {}).get("target_repo")
            if repo_url and item["source_type"] == "repository":
                item["repo_url"] = str(repo_url)
        enriched.append(item)
    return enriched


def _prepare_targets_sync(
    targets_info: list[dict[str, Any]],
    *,
    run_id: str,
    cfg: Settings,
    scope_mode: str,
    diff_base: str | None,
    clone_fn: Any = None,
    repo_tokens: Mapping[str, str | None] | None = None,
) -> tuple[list[dict[str, Any]], str | None]:
    resolved_clone = clone_fn or clone_repository
    token_map = repo_tokens or {}
    for target in targets_info:
        details = target["details"]
        if target["type"] == "repository":
            repo_url = str(details["target_repo"])
            token = token_map.get(repo_url, cfg.github.token)
            details["cloned_repo_path"] = resolved_clone(
                repo_url,
                run_id,
                token=token,
            )
        elif target["type"] == "api_spec" and details.get("source") == "postman_api":
            uid = details["collection_uid"]
            collection = fetch_postman_collection(uid, cfg.integrations.postman_api_key or "")
            details["target_spec"] = write_fetched_collection(collection, uid)

    rewrite_localhost_targets(targets_info, "host.docker.internal")
    local_sources = collect_local_sources(targets_info)
    local_sources.extend(stage_api_specs(targets_info, run_id))

    diff_input = [
        {
            "source_path": str(src["source_path"]),
            "workspace_subdir": str(src.get("workspace_subdir") or ""),
        }
        for src in local_sources
        if src.get("source_path")
    ]
    diff_result = resolve_diff_scope_context(
        diff_input,
        scope_mode=scope_mode,
        diff_base=diff_base,
        non_interactive=True,
    )
    diff_text = diff_result.instruction_block if diff_result.active else None
    return local_sources, diff_text


async def prepare_mission_targets(
    raw_targets: Sequence[str],
    *,
    cfg: Settings,
    scope_mode: str = "auto",
    diff_base: str | None = None,
    run_id: str | None = None,
    clone_fn: Any = None,
) -> PreparedMissionTargets:
    """Async target classification, remote repo cloning, API spec staging, & diff detection."""
    targets_info = classify_targets(raw_targets, cfg=cfg)
    resolved_run_id = run_id or generate_run_name(targets_info)
    repo_tokens: dict[str, str | None] = {}
    for target in targets_info:
        if target.get("type") == "repository":
            repo_url = str((target.get("details") or {}).get("target_repo") or "")
            if repo_url and repo_url not in repo_tokens:
                repo_tokens[repo_url] = await resolve_token_for_repo_url(repo_url, cfg=cfg)
    local_sources, diff_text = await asyncio.to_thread(
        _prepare_targets_sync,
        targets_info,
        run_id=resolved_run_id,
        cfg=cfg,
        scope_mode=scope_mode,
        diff_base=diff_base,
        clone_fn=clone_fn,
        repo_tokens=repo_tokens,
    )
    return PreparedMissionTargets(
        run_id=resolved_run_id,
        targets_info=targets_info,
        scope_targets=build_scope_targets(targets_info),
        local_sources=local_sources,
        persisted_mounts=build_persisted_mounts(targets_info, local_sources),
        is_whitebox=is_whitebox_scan(targets_info),
        is_diff_scoped=bool(diff_text),
        diff_text=diff_text,
    )


def cleanup_run_staging(run_id: str) -> None:
    """Remove temporary repository clones and staged API specs for *run_id*."""
    tmp_root = Path(tempfile.gettempdir())
    for subdir in ("synapse_repos", "synapse_api_specs"):
        shutil.rmtree(tmp_root / subdir / run_id, ignore_errors=True)


async def resolve_token_for_repo_url(repo_url: str, *, cfg: Settings) -> str | None:
    """Resolve GitHub PAT or GitHub App installation token for *repo_url* if configured."""
    has_creds = bool(
        (cfg.github.token or "").strip()
        or (cfg.github.app_id and cfg.github.app_installation_id and cfg.github.app_private_key)
    )
    if not has_creds:
        return None
    if repo_url.startswith(("http://", "https://")):
        try:
            ref = parse_github_remote(repo_url, server_url=cfg.github.server_url)
            return await resolve_github_access_token(cfg, api_base=ref.api_base)
        except Exception:  # noqa: BLE001
            return (cfg.github.token or "").strip() or None
    return None


async def remount_sources_for_cold_run(
    mounts: Sequence[Mapping[str, Any]],
    *,
    temp_session_id: str,
    cfg: Settings,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Rehydrate mountable local directories or clone remote repos for cold remediation."""
    local_sources: list[dict[str, Any]] = []
    sanitized_mounts: list[dict[str, Any]] = []
    for mount in mounts:
        subdir = str(mount.get("workspace_subdir") or "").strip()
        if not subdir or subdir == "api-specs":
            continue
        src_path = str(mount.get("host_source_path") or mount.get("source_path") or "").strip()
        repo_url = str(mount.get("repo_url") or "").strip()
        if src_path and Path(src_path).is_dir():
            resolved = str(Path(src_path).resolve())
            local_sources.append(
                {
                    "source_path": resolved,
                    "workspace_subdir": subdir,
                    "protect_metadata": bool(mount.get("protect_metadata", True)),
                    "read_only": bool(mount.get("read_only", False)),
                }
            )
            sanitized_mounts.append({**dict(mount), "host_source_path": resolved})
        elif repo_url:
            clone_token = await resolve_token_for_repo_url(repo_url, cfg=cfg)
            cloned = await asyncio.to_thread(
                clone_repository,
                repo_url,
                temp_session_id,
                dest_name=subdir,
                token=clone_token,
            )
            local_sources.append(
                {
                    "source_path": cloned,
                    "workspace_subdir": subdir,
                    "protect_metadata": False,
                    "read_only": False,
                }
            )
            sanitized_mounts.append(
                {**dict(mount), "source_type": "repository", "host_source_path": cloned}
            )
    return local_sources, sanitized_mounts


def discover_latest_run_dir(runs_root: Path | None = None) -> Path | None:
    """Return the most recently updated SYNAPSE run directory under *runs_root*."""
    root = (runs_root or (Path.cwd() / "synapse_runs")).expanduser()
    if not root.is_dir():
        return None
    candidates: list[tuple[float, Path]] = []
    for child in root.iterdir():
        if not child.is_dir():
            continue
        markers = [
            p
            for p in (
                child / "run.json",
                child / "vulnerabilities.json",
                child / "events.jsonl",
            )
            if p.is_file()
        ]
        if not markers:
            continue
        latest_mtime = max(p.stat().st_mtime for p in markers)
        candidates.append((latest_mtime, child.resolve()))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def _apply_lifecycle_record(by_id: dict[str, dict[str, Any]], ev: dict[str, Any]) -> None:
    aid = str(ev.get("agent_id") or "").strip()
    if not aid or ev.get("type") != "agent_lifecycle":
        return
    raw_data = ev.get("data")
    data: dict[str, Any] = raw_data if isinstance(raw_data, dict) else {}
    existing = by_id.setdefault(
        aid,
        {
            "agent_id": aid,
            "name": str(ev.get("agent_name") or aid),
            "role": str(ev.get("role") or "BREACH"),
            "parent_id": data.get("parent_id"),
            "depth": int(data.get("depth") or 0),
            "task": "",
            "skills": list(data.get("skills") or []),
            "status": str(data.get("status") or "running"),
            "error": data.get("error"),
        },
    )
    for ev_key, node_key in (("agent_name", "name"), ("role", "role")):
        if ev.get(ev_key):
            existing[node_key] = str(ev[ev_key])
    for key in ("status", "parent_id", "error"):
        if data.get(key) is not None and data.get(key) != "":
            existing[key] = data[key]
    if data.get("depth") is not None:
        existing["depth"] = int(data["depth"])
    if data.get("skills"):
        existing["skills"] = list(data["skills"])


def _reconstruct_agents_from_events(run_dir: Path) -> list[dict[str, Any]]:
    events_file = run_dir / "events.jsonl"
    if not events_file.is_file():
        return []
    by_id: dict[str, dict[str, Any]] = {}
    for line in events_file.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            ev = json.loads(stripped)
        except ValueError:
            continue
        if isinstance(ev, dict):
            _apply_lifecycle_record(by_id, ev)
    return list(by_id.values())


def load_disk_agents(run_dir: Path) -> dict[str, Any]:
    """Load persisted agent hierarchy from ``state/agents.json`` or ``events.jsonl``."""
    agents_file = run_dir / "state" / "agents.json"
    nodes: list[dict[str, Any]] = []
    if agents_file.is_file():
        try:
            raw = json.loads(agents_file.read_text(encoding="utf-8"))
            raw_list = raw.get("agents") if isinstance(raw, dict) else None
            if isinstance(raw_list, list):
                nodes = [dict(item) for item in raw_list if isinstance(item, dict)]
        except ValueError:
            nodes = []

    if not nodes:
        nodes = _reconstruct_agents_from_events(run_dir)

    edges = [
        {"parent_id": n["parent_id"], "child_id": n["agent_id"]}
        for n in nodes
        if n.get("parent_id") is not None and n.get("agent_id") is not None
    ]
    by_status: dict[str, int] = {}
    for item in nodes:
        st = str(item.get("status") or "unknown")
        by_status[st] = by_status.get(st, 0) + 1
    return {
        "total": len(nodes),
        "by_status": by_status,
        "agents": nodes,
        "edges": edges,
    }


__all__ = [
    "PreparedMissionTargets",
    "build_persisted_mounts",
    "build_scope_targets",
    "classify_targets",
    "cleanup_run_staging",
    "discover_latest_run_dir",
    "load_disk_agents",
    "prepare_mission_targets",
    "remount_sources_for_cold_run",
    "resolve_token_for_repo_url",
]
