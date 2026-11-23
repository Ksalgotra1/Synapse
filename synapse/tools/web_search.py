"""Interactive operator input pause (``wait_for_user``) and ``web_search`` tools."""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import sys
from typing import Any

import httpx
from agents import RunContextWrapper, function_tool

from synapse.tools.nullish import clean_optional


_EXA_SEARCH_URL = "https://api.exa.ai/search"
_PERPLEXITY_SEARCH_URL = "https://api.perplexity.ai/search"


@function_tool
async def wait_for_user(
    ctx: RunContextWrapper[Any],
    prompt: str,
    reason: str | None = None,
) -> str:
    """Pause and request interactive operator input (when interactive mode is enabled)."""
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    callback = inner.get("user_input_callback")
    if callable(callback):
        cleaned_reason = clean_optional(reason)
        sig = inspect.signature(callback)
        accepts_meta = "agent_id" in sig.parameters or any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
        if accepts_meta:
            raw = callback(
                prompt,
                cleaned_reason,
                agent_id=inner.get("agent_id"),
                agent_name=inner.get("agent_name"),
                role=inner.get("role"),
            )
        else:
            raw = callback(prompt, cleaned_reason)
        answer = await raw if inspect.isawaitable(raw) else raw
        return json.dumps(
            {"success": True, "response": str(answer or "").strip()},
            ensure_ascii=False,
        )

    if not inner.get("interactive"):
        return json.dumps(
            {
                "success": False,
                "error": "Interactive operator input is disabled in headless mode.",
            },
            ensure_ascii=False,
        )

    sys.stdout.write(f"\n[SYNAPSE INPUT REQUESTED] {prompt}\n> ")
    sys.stdout.flush()
    line = await asyncio.to_thread(sys.stdin.readline)
    return json.dumps({"success": True, "response": line.strip()}, ensure_ascii=False)


def _resolve_search_credentials(ctx: RunContextWrapper[Any]) -> tuple[str | None, str | None]:
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    settings = inner.get("settings")
    exa_key: str | None = None
    perplexity_key: str | None = None
    if settings is not None:
        integrations = getattr(settings, "integrations", None)
        if integrations is not None:
            exa_key = getattr(integrations, "exa_api_key", None)
            perplexity_key = getattr(integrations, "perplexity_api_key", None)
    exa_key = exa_key or clean_optional(os.environ.get("EXA_API_KEY"))
    perplexity_key = perplexity_key or clean_optional(os.environ.get("PERPLEXITY_API_KEY"))
    return exa_key, perplexity_key


@function_tool(timeout=30)
async def web_search(ctx: RunContextWrapper[Any], query: str, num_results: int = 5) -> str:
    """Search public web documentation or advisories via Exa or Perplexity."""
    cleaned_query = clean_optional(query)
    if not cleaned_query:
        return json.dumps({"success": False, "error": "query is required."})

    exa_key, perplexity_key = _resolve_search_credentials(ctx)
    limit = max(1, min(int(num_results), 10))

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            if exa_key:
                resp = await client.post(
                    _EXA_SEARCH_URL,
                    headers={"x-api-key": exa_key, "Content-Type": "application/json"},
                    json={
                        "query": cleaned_query,
                        "numResults": limit,
                        "contents": {"text": {"maxCharacters": 1200}},
                    },
                )
                resp.raise_for_status()
                payload = resp.json()
                results = [
                    {
                        "title": item.get("title") or "",
                        "url": item.get("url") or "",
                        "snippet": str(item.get("text") or "")[:1200],
                    }
                    for item in (payload.get("results") or [])
                ]
                return json.dumps(
                    {"success": True, "provider": "exa", "results": results},
                    ensure_ascii=False,
                )

            if perplexity_key:
                resp = await client.post(
                    _PERPLEXITY_SEARCH_URL,
                    headers={
                        "Authorization": f"Bearer {perplexity_key}",
                        "Content-Type": "application/json",
                    },
                    json={"query": cleaned_query, "max_results": limit},
                )
                resp.raise_for_status()
                payload = resp.json()
                results = [
                    {
                        "title": item.get("title") or "",
                        "url": item.get("url") or "",
                        "snippet": str(item.get("snippet") or item.get("text") or "")[:1200],
                    }
                    for item in (payload.get("results") or [])
                ]
                return json.dumps(
                    {"success": True, "provider": "perplexity", "results": results},
                    ensure_ascii=False,
                )
    except httpx.HTTPError as exc:
        return json.dumps(
            {"success": False, "error": f"Web search request failed: {exc}"},
            ensure_ascii=False,
        )

    return json.dumps(
        {"success": False, "error": "No EXA_API_KEY or PERPLEXITY_API_KEY configured."},
        ensure_ascii=False,
    )


WAIT_FOR_USER_TOOLS = [wait_for_user]
WEB_SEARCH_TOOLS = [web_search]

__all__ = [
    "WAIT_FOR_USER_TOOLS",
    "WEB_SEARCH_TOOLS",
    "wait_for_user",
    "web_search",
]
