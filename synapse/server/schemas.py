"""Pydantic v2 request and response schemas for SYNAPSE's FastAPI control plane."""

from typing import Any, Literal

from pydantic import BaseModel, Field

from synapse.config.settings import BudgetPolicy, NetworkPolicyMode
from synapse.skills import RoleType


class HealthResponse(BaseModel):
    """Server health and active mission capacity overview."""

    status: Literal["ok"] = "ok"
    version: str = "0.1.0"
    active_missions: int = 0
    total_missions: int = 0


class CreateMissionRequest(BaseModel):
    """Request payload for ``POST /api/missions``."""

    targets: list[str] = Field(..., min_length=1)
    scan_mode: Literal["quick", "standard", "deep"] = "standard"
    instruction: str | None = None
    role: RoleType = "CORE"
    single_agent: bool = False
    skills: list[str] = Field(default_factory=list)
    model: str | None = None
    scope_mode: Literal["auto", "diff", "full"] = "auto"
    diff_base: str | None = None
    max_turns: int = Field(default=500, ge=1)
    max_agents: int | None = Field(default=None, ge=1, le=200)
    max_concurrency: int | None = Field(default=None, ge=1, le=32)
    child_max_turns: int | None = Field(default=None, ge=1, le=500)
    no_dedupe: bool = False
    auto_remediate: bool = False
    auto_pr: bool = False
    draft_pr: bool = False
    max_gate_retries: int | None = Field(default=None, ge=0, le=5)
    interactive: bool = False
    network_policy: NetworkPolicyMode | None = None
    allow_registries: bool | None = None
    allow_domains: list[str] = Field(default_factory=list)
    exclude_paths: list[str] = Field(default_factory=list)
    max_rps: float | None = Field(default=None, gt=0)
    allow_oob: bool | None = None
    max_budget_usd: float | None = Field(default=None, gt=0)
    budget_policy: BudgetPolicy | None = None


class LedgerSummary(BaseModel):
    """Accumulated token, cache, and cost accounting."""

    requests: int = 0
    input_tokens: int = 0
    cached_input_tokens: int = 0
    output_tokens: int = 0
    reasoning_tokens: int = 0
    total_cost_usd: float = 0.0


class MissionSummaryResponse(BaseModel):
    """Summary metadata returned by mission creation and listing endpoints."""

    mission_id: str
    run_dir: str
    status: str
    scan_mode: str = "standard"
    created_at: str | None = None
    updated_at: str | None = None
    findings_count: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    targets: list[dict[str, Any]] = Field(default_factory=list)
    is_live: bool = False


class MissionDetailResponse(MissionSummaryResponse):
    """Detailed mission state including agents, cost ledger, Caido URL, and reports."""

    role: str = "CORE"
    model_name: str | None = None
    caido_url: str | None = None
    elapsed_seconds: float | None = None
    executive_summary: str | None = None
    ledger: LedgerSummary = Field(default_factory=LedgerSummary)
    agents: dict[str, Any] = Field(default_factory=dict)
    pending_user_prompt: dict[str, Any] | None = None
    has_report: bool = False
    has_sarif: bool = False
    error: str | None = None


class SteerAgentRequest(BaseModel):
    """Operator steering payload for ``POST /api/missions/{id}/agents/{agent_id}/steer``."""

    message: str = Field(..., min_length=1)
    priority: Literal["normal", "high", "urgent"] = "high"


class SteerAgentResponse(BaseModel):
    """Confirmation of live operator steering delivery."""

    success: bool = True
    mode: str
    message_id: str
    delivered_to: str
    woke_recipient: bool = False


class RemediateFindingRequest(BaseModel):
    """Payload for ``POST /api/missions/{id}/findings/{report_id}/remediate``."""

    model: str | None = None
    max_turns: int = Field(default=120, ge=1, le=500)
    max_gate_retries: int | None = Field(default=None, ge=0, le=5)
    auto_pr: bool = False
    draft_pr: bool = False
    wait: bool = False


class RemediateAttemptSummary(BaseModel):
    """Compact summary of one ``MEND -> GATE`` attempt."""

    attempt: int
    mend_agent_id: str
    gate_agent_id: str
    decision: str
    diff_sha256: str
    gate_reported_sha256: str = ""
    reason: str
    scope: str = ""
    provenance_error: str | None = None


class RemediateFindingResponse(BaseModel):
    """Response for async ``202`` queued or synchronous ``200`` completed remediation."""

    status: str
    mission_id: str
    report_id: str
    approved: bool | None = None
    decision: str | None = None
    diff_sha256: str | None = None
    patch_path: str | None = None
    reason: str | None = None
    scope: str | None = None
    cost_usd: float | None = None
    attempts: list[RemediateAttemptSummary] = Field(default_factory=list)
    pr: dict[str, Any] | None = None
    error: str | None = None


class CreatePRRequest(BaseModel):
    """Payload for ``POST /api/missions/{id}/findings/{report_id}/pr``."""

    publish: bool = False
    draft: bool = False
    force_publish: bool = False
    base_branch: str | None = None
    repo_path: str | None = None
    remote: str = "origin"


class CreatePRResponse(BaseModel):
    """Outcome of staging a ``synapse/fix-<id>`` branch or publishing a GitHub PR."""

    report_id: str
    status: str
    branch_name: str
    base_branch: str
    commit_sha: str
    patch_sha256: str
    staged_diff_sha256: str
    rebased: bool
    proposal_md_path: str
    pr_title: str
    published: bool = False
    blocked_by_policy: bool = False
    pr_url: str | None = None
    pr_number: int | None = None
    draft: bool = False
    already_exists: bool = False
    advises_private_disclosure: bool = False
    message: str = ""


class FindingsListResponse(BaseModel):
    """List of findings plus attached GATE verdicts and PR status records."""

    mission_id: str
    total: int
    severity_counts: dict[str, int]
    findings: list[dict[str, Any]]
    gate_verdicts: dict[str, dict[str, Any]]
    pr_records: dict[str, dict[str, Any]]


class FindingDetailResponse(BaseModel):
    """Full detail payload for a single finding including GATE verdict and patch diff."""

    mission_id: str
    finding: dict[str, Any]
    gate_verdict: dict[str, Any] | None = None
    pr_record: dict[str, Any] | None = None
    patch_diff: str | None = None


class BlackboardResponse(BaseModel):
    """Live or persisted mission blackboard state snapshot."""

    mission_id: str
    threat_models: dict[str, dict[str, Any]] = Field(default_factory=dict)
    coverage: list[dict[str, Any]] = Field(default_factory=list)
    notes: list[dict[str, Any]] = Field(default_factory=list)
    todos: list[dict[str, Any]] = Field(default_factory=list)


class MissionBudgetStatusResponse(BaseModel):
    """Pause state and live LLM budget summary returned by control endpoints."""

    mission_id: str
    paused: bool = False
    pause_reason: str | None = None
    max_budget_usd: float | None = None
    budget_policy: BudgetPolicy = "stop"
    spent_usd: float = 0.0
    remaining_usd: float | None = None
    resume_epoch: int = 0


class ResumeMissionRequest(BaseModel):
    """Payload for ``POST /api/missions/{id}/resume``."""

    max_budget_usd: float | None = Field(default=None, gt=0)


class BudgetUpdateRequest(BaseModel):
    """Payload for ``POST /api/missions/{id}/budget``."""

    max_budget_usd: float | None = Field(default=None, gt=0)
    auto_resume: bool = True


__all__ = [
    "BlackboardResponse",
    "BudgetUpdateRequest",
    "CreateMissionRequest",
    "CreatePRRequest",
    "CreatePRResponse",
    "FindingDetailResponse",
    "FindingsListResponse",
    "HealthResponse",
    "LedgerSummary",
    "MissionBudgetStatusResponse",
    "MissionDetailResponse",
    "MissionSummaryResponse",
    "RemediateAttemptSummary",
    "RemediateFindingRequest",
    "RemediateFindingResponse",
    "ResumeMissionRequest",
    "SteerAgentRequest",
    "SteerAgentResponse",
]
