"""Headless FastAPI REST & native SSE control plane for SYNAPSE (``synapse serve``)."""

from __future__ import annotations

import hmac
import logging
import secrets
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Annotated, Any

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
from fastapi.sse import EventSourceResponse, ServerSentEvent

from synapse.config.loader import load_settings
from synapse.server.events import MissionEventBus
from synapse.server.manager import MissionManager
from synapse.server.schemas import (
    BlackboardResponse,
    BudgetUpdateRequest,
    CreateMissionRequest,
    CreatePRRequest,
    CreatePRResponse,
    FindingDetailResponse,
    FindingsListResponse,
    HealthResponse,
    MissionBudgetStatusResponse,
    MissionDetailResponse,
    MissionSummaryResponse,
    RemediateFindingRequest,
    RemediateFindingResponse,
    ResumeMissionRequest,
    SteerAgentRequest,
    SteerAgentResponse,
)


if TYPE_CHECKING:
    from collections.abc import AsyncIterable, AsyncIterator, Sequence
    from pathlib import Path

    from synapse.config.settings import Settings


logger = logging.getLogger(__name__)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _parse_last_event_id(raw: str | None) -> int:
    cleaned = str(raw or "").strip()
    if cleaned.isdigit():
        return int(cleaned)
    return 0


def _http_error_from_exception(exc: Exception) -> HTTPException:
    if isinstance(exc, ValueError):
        return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    if isinstance(exc, PermissionError):
        return HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    if isinstance(exc, FileNotFoundError | KeyError):
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
    if isinstance(exc, RuntimeError):
        return HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))
    return HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc))


def _make_auth_dependency(expected_key: str | None) -> Any:
    cleaned_expected = (expected_key or "").strip()

    async def _require_api_key(
        authorization: Annotated[str | None, Header()] = None,
        x_api_key: Annotated[str | None, Header(alias="X-API-Key")] = None,
    ) -> None:
        if not cleaned_expected:
            return
        candidate = ""
        if authorization and authorization.lower().startswith("bearer "):
            candidate = authorization[7:].strip()
        elif x_api_key:
            candidate = x_api_key.strip()
        if not candidate or not hmac.compare_digest(candidate, cleaned_expected):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing SYNAPSE server API key.",
                headers={"WWW-Authenticate": "Bearer"},
            )

    return _require_api_key


def _register_mission_routes(app: FastAPI, mgr: MissionManager, auth_dep: Any) -> None:
    @app.get("/healthz", response_model=HealthResponse, tags=["system"])
    async def healthz() -> HealthResponse:
        missions = mgr.list_missions()
        return HealthResponse(
            status="ok",
            version="0.1.0",
            active_missions=mgr.active_missions_count,
            total_missions=len(missions),
        )

    @app.post(
        "/api/missions",
        response_model=MissionSummaryResponse,
        status_code=status.HTTP_201_CREATED,
        dependencies=[Depends(auth_dep)],
        tags=["missions"],
    )
    async def create_mission(req: CreateMissionRequest) -> MissionSummaryResponse:
        try:
            return await mgr.start_mission(req)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.get(
        "/api/missions",
        response_model=list[MissionSummaryResponse],
        dependencies=[Depends(auth_dep)],
        tags=["missions"],
    )
    async def list_missions() -> list[MissionSummaryResponse]:
        return mgr.list_missions()

    @app.get(
        "/api/missions/{mission_id}",
        response_model=MissionDetailResponse,
        dependencies=[Depends(auth_dep)],
        tags=["missions"],
    )
    async def get_mission(mission_id: str) -> MissionDetailResponse:
        try:
            return mgr.get_mission(mission_id)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.post(
        "/api/missions/{mission_id}/cancel",
        response_model=MissionSummaryResponse,
        dependencies=[Depends(auth_dep)],
        tags=["missions"],
    )
    async def cancel_mission(mission_id: str) -> MissionSummaryResponse:
        try:
            return await mgr.cancel_mission(mission_id)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.get(
        "/api/missions/{mission_id}/budget",
        response_model=MissionBudgetStatusResponse,
        dependencies=[Depends(auth_dep)],
        tags=["missions"],
    )
    async def get_mission_budget(mission_id: str) -> MissionBudgetStatusResponse:
        try:
            return mgr.get_budget_status(mission_id)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.post(
        "/api/missions/{mission_id}/pause",
        response_model=MissionBudgetStatusResponse,
        dependencies=[Depends(auth_dep)],
        tags=["missions"],
    )
    async def pause_mission(mission_id: str) -> MissionBudgetStatusResponse:
        try:
            return mgr.pause_mission(mission_id)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.post(
        "/api/missions/{mission_id}/resume",
        response_model=MissionBudgetStatusResponse,
        dependencies=[Depends(auth_dep)],
        tags=["missions"],
    )
    async def resume_mission(
        mission_id: str,
        req: ResumeMissionRequest | None = None,
    ) -> MissionBudgetStatusResponse:
        try:
            return mgr.resume_mission(mission_id, req or ResumeMissionRequest())
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.post(
        "/api/missions/{mission_id}/budget",
        response_model=MissionBudgetStatusResponse,
        dependencies=[Depends(auth_dep)],
        tags=["missions"],
    )
    async def update_mission_budget(
        mission_id: str,
        req: BudgetUpdateRequest,
    ) -> MissionBudgetStatusResponse:
        try:
            return mgr.update_mission_budget(mission_id, req)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.get(
        "/api/missions/{mission_id}/events",
        response_class=EventSourceResponse,
        dependencies=[Depends(auth_dep)],
        tags=["events"],
    )
    async def stream_mission_events(
        mission_id: str,
        request: Request,
        since_id: int = Query(default=0, ge=0),
        follow: bool = Query(default=True),
    ) -> AsyncIterable[ServerSentEvent]:
        try:
            live_bus, events_path = mgr.get_live_bus_or_events_path(mission_id)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

        header_since = _parse_last_event_id(request.headers.get("last-event-id"))
        effective_since = max(0, since_id, header_since)

        if live_bus is not None and follow and not live_bus.is_closed:
            async for event in live_bus.subscribe(since_id=effective_since):
                if await request.is_disconnected():
                    break
                yield ServerSentEvent(
                    raw_data=event.to_json(),
                    event=event.type,
                    id=str(event.id),
                )
            return

        replay_bus = live_bus or MissionEventBus(events_path.parent, run_id=mission_id)
        for event in replay_bus.replay_since(effective_since):
            if await request.is_disconnected():
                break
            yield ServerSentEvent(
                raw_data=event.to_json(),
                event=event.type,
                id=str(event.id),
            )


def _register_finding_and_action_routes(app: FastAPI, mgr: MissionManager, auth_dep: Any) -> None:
    @app.get(
        "/api/missions/{mission_id}/findings",
        response_model=FindingsListResponse,
        dependencies=[Depends(auth_dep)],
        tags=["findings"],
    )
    async def list_findings(mission_id: str) -> FindingsListResponse:
        try:
            return mgr.get_findings(mission_id)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.get(
        "/api/missions/{mission_id}/findings/{report_id}",
        response_model=FindingDetailResponse,
        dependencies=[Depends(auth_dep)],
        tags=["findings"],
    )
    async def get_finding_detail(mission_id: str, report_id: str) -> FindingDetailResponse:
        try:
            return mgr.get_finding_detail(mission_id, report_id)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.get(
        "/api/missions/{mission_id}/blackboard",
        response_model=BlackboardResponse,
        dependencies=[Depends(auth_dep)],
        tags=["blackboard"],
    )
    async def get_blackboard(mission_id: str) -> BlackboardResponse:
        try:
            return mgr.get_blackboard(mission_id)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.get(
        "/api/missions/{mission_id}/report",
        response_class=PlainTextResponse,
        dependencies=[Depends(auth_dep)],
        tags=["reports"],
    )
    async def get_report_markdown(mission_id: str) -> PlainTextResponse:
        try:
            content = mgr.get_report_markdown(mission_id)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc
        return PlainTextResponse(content=content, media_type="text/markdown; charset=utf-8")

    @app.get(
        "/api/missions/{mission_id}/sarif",
        dependencies=[Depends(auth_dep)],
        tags=["reports"],
    )
    async def get_report_sarif(mission_id: str) -> JSONResponse:
        try:
            payload = mgr.get_sarif_json(mission_id)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc
        return JSONResponse(content=payload, media_type="application/sarif+json")

    @app.post(
        "/api/missions/{mission_id}/agents/{agent_id}/steer",
        response_model=SteerAgentResponse,
        dependencies=[Depends(auth_dep)],
        tags=["agents"],
    )
    async def steer_agent(
        mission_id: str,
        agent_id: str,
        req: SteerAgentRequest,
    ) -> SteerAgentResponse:
        try:
            return mgr.steer_agent(mission_id, agent_id, req)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc

    @app.post(
        "/api/missions/{mission_id}/findings/{report_id}/remediate",
        response_model=RemediateFindingResponse,
        dependencies=[Depends(auth_dep)],
        tags=["remediation"],
    )
    async def remediate_finding_endpoint(
        mission_id: str,
        report_id: str,
        req: RemediateFindingRequest | None = None,
    ) -> JSONResponse:
        payload_req = req or RemediateFindingRequest()
        try:
            code, resp = await mgr.trigger_remediation(mission_id, report_id, payload_req)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc
        return JSONResponse(status_code=code, content=resp.model_dump())

    @app.post(
        "/api/missions/{mission_id}/findings/{report_id}/pr",
        response_model=CreatePRResponse,
        dependencies=[Depends(auth_dep)],
        tags=["remediation"],
    )
    async def create_finding_pr_endpoint(
        mission_id: str,
        report_id: str,
        req: CreatePRRequest | None = None,
    ) -> CreatePRResponse:
        payload_req = req or CreatePRRequest()
        try:
            return await mgr.create_finding_pr(mission_id, report_id, payload_req)
        except Exception as exc:
            raise _http_error_from_exception(exc) from exc


def create_app(
    *,
    settings: Settings | None = None,
    runs_root: Path | str | None = None,
    manager: MissionManager | None = None,
    reap_orphans_on_startup: bool = False,
) -> FastAPI:
    """Build and configure the FastAPI REST + native ``fastapi.sse`` control plane."""
    cfg = settings or load_settings()
    mgr = manager or MissionManager(settings=cfg, runs_root=runs_root)
    auth_dep = _make_auth_dependency(cfg.server.api_key)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        await mgr.reconcile_stale_runs(reap_orphans=reap_orphans_on_startup)
        try:
            yield
        finally:
            await mgr.shutdown()

    app = FastAPI(
        title="SYNAPSE Control Plane",
        version="0.1.0",
        description="Autonomous security discovery, validation, and verified remediation API",
        lifespan=lifespan,
    )
    app.state.mission_manager = mgr

    origins = list(cfg.server.cors_origins)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    _register_mission_routes(app, mgr, auth_dep)
    _register_finding_and_action_routes(app, mgr, auth_dep)
    return app


def run_server(
    *,
    host: str | None = None,
    port: int | None = None,
    runs_dir: Path | str | None = None,
    api_key: str | None = None,
    allow_unauthenticated: bool = False,
    allowed_workspace_roots: Sequence[str] | None = None,
    settings: Settings | None = None,
) -> None:
    """Start Uvicorn serving the SYNAPSE FastAPI control plane."""
    cfg = settings or load_settings()
    server_updates: dict[str, Any] = {"enforce_workspace_roots": True}
    if api_key:
        server_updates["api_key"] = api_key
    if allowed_workspace_roots:
        server_updates["allowed_workspace_roots"] = list(
            dict.fromkeys([*cfg.server.allowed_workspace_roots, *allowed_workspace_roots])
        )
    cfg = cfg.model_copy(update={"server": cfg.server.model_copy(update=server_updates)})

    resolved_host = (host or cfg.server.host).strip()
    resolved_port = int(port if port is not None else cfg.server.port)
    effective_allow_unauth = bool(allow_unauthenticated or cfg.server.allow_unauthenticated)
    if resolved_host not in _LOOPBACK_HOSTS and not (cfg.server.api_key or "").strip():
        if not effective_allow_unauth:
            raise ValueError(
                f"Refusing to bind SYNAPSE server on non-loopback host {resolved_host!r} "
                "without an API key. Provide --api-key / SYNAPSE_SERVER_API_KEY, or pass "
                "--allow-unauthenticated (SYNAPSE_SERVER_ALLOW_UNAUTHENTICATED=true)."
            )
        logger.warning(
            "Binding SYNAPSE server on non-loopback host %s without authentication because "
            "allow_unauthenticated=True.",
            resolved_host,
        )
    elif not (cfg.server.api_key or "").strip() and not effective_allow_unauth:
        ephemeral_key = secrets.token_urlsafe(32)
        cfg = cfg.model_copy(
            update={"server": cfg.server.model_copy(update={"api_key": ephemeral_key})}
        )
        logger.warning(
            "No SYNAPSE server API key configured for loopback bind %s; "
            "generated ephemeral bearer token for this session: %s",
            resolved_host,
            ephemeral_key,
        )
    app = create_app(settings=cfg, runs_root=runs_dir, reap_orphans_on_startup=True)
    uvicorn.run(app, host=resolved_host, port=resolved_port, log_level="info")


__all__ = ["create_app", "run_server"]
