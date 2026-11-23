"""Opt-in live LLM streaming and GitHub API smoke tests (never run in offline CI)."""

from __future__ import annotations

import os

import httpx
import pytest
from agents.models.interface import ModelTracing
from openai.types.responses import ResponseCompletedEvent

from synapse.config.loader import load_settings
from synapse.config.models import DEFAULT_MODEL, SynapseProvider
from synapse.core.inputs import make_model_settings


@pytest.mark.live_llm
async def test_live_llm_streaming_smoke() -> None:
    if os.environ.get("SYNAPSE_LIVE_LLM_TEST") != "1":
        pytest.skip("Set SYNAPSE_LIVE_LLM_TEST=1 with a provider API key to run live LLM checks")

    cfg = load_settings()
    target_model = os.environ.get("SYNAPSE_LIVE_TEST_MODEL") or cfg.llm.model or DEFAULT_MODEL
    if not cfg.llm.resolve_api_key(target_model):
        pytest.skip("No LLM API key resolved for live streaming test")

    provider = SynapseProvider(cfg)
    model = provider.get_model(target_model)
    saw_completed = False
    async for ev in model.stream_response(
        "Respond concisely.",
        "Reply with exact word: PONG",
        make_model_settings(cfg, model_name=target_model),
        [],
        None,
        [],
        tracing=ModelTracing.DISABLED,
        previous_response_id=None,
        conversation_id=None,
        prompt=None,
    ):
        if (
            isinstance(ev, ResponseCompletedEvent)
            or getattr(ev, "type", None) == "response.completed"
        ):
            saw_completed = True
    assert saw_completed is True


@pytest.mark.live_github
async def test_live_github_api_connectivity() -> None:
    if os.environ.get("SYNAPSE_LIVE_GITHUB_TEST") != "1":
        pytest.skip("Set SYNAPSE_LIVE_GITHUB_TEST=1 with GITHUB_TOKEN and SYNAPSE_TEST_GITHUB_REPO")

    token = os.environ.get("GITHUB_TOKEN", "").strip()
    repo_slug = os.environ.get("SYNAPSE_TEST_GITHUB_REPO", "").strip()
    if not token or "/" not in repo_slug:
        pytest.skip("GITHUB_TOKEN and SYNAPSE_TEST_GITHUB_REPO (owner/repo) required")

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.get(
            f"https://api.github.com/repos/{repo_slug}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {token}",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        assert resp.status_code == 200
        assert resp.json().get("full_name", "").lower() == repo_slug.lower()
