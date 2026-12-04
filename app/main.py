from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import asdict
from typing import Any
from uuid import uuid4

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from redis import Redis

from aegislayer.audit.events import EventRecorder
from aegislayer.cache.guard import PromptCacheGuard
from aegislayer.config import Settings, get_settings
from aegislayer.contracts import OrgPrincipal
from aegislayer.database.isolation import set_rls_enabled
from aegislayer.database.pool import create_app_pool
from aegislayer.egress.inspection import EgressGuard
from aegislayer.errors import OrgContextError, PolicyViolationError
from aegislayer.identity.jwt import mint_login_token
from aegislayer.identity.middleware import IdentityMiddleware
from aegislayer.memory.guard import MemoryGuard
from aegislayer.retrieval.guard import RetrievalGuard
from app.agent import run_agent
from app.auth import authenticate_user, resolve_principal
from app.embeddings import get_embedder
from app.ingest import ingest_document
from app.llm import get_llm
from app.logs import read_audit_logs, write_audit_log
from app.models import AgentRequest, AskRequest, DocumentIn, LoginRequest
from app.rag import answer_question
from control_api.routes import router as control_router


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    cfg.validate_startup()

    state: dict[str, Any] = {}

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        set_rls_enabled(cfg.owner_database_url, enabled=cfg.guards.enforce_rls)
        pool = create_app_pool(cfg.app_database_url)
        redis_client = Redis.from_url(cfg.redis_url, decode_responses=True)
        with pool.connection() as conn:
            org_rows = conn.execute("SELECT org_id, name, code FROM app.organizations").fetchall()
        org_codes = {org_id: code for org_id, _, code in org_rows}
        org_names = {org_id: name for org_id, name, _ in org_rows}

        state["pool"] = pool
        state["redis"] = redis_client
        state["events"] = EventRecorder(redis_client, pool)
        state["cache"] = PromptCacheGuard(redis_client)
        state["memory"] = MemoryGuard(redis_client)
        state["retrieval"] = RetrievalGuard()
        state["egress"] = EgressGuard(org_codes, cfg.link_domain_set)
        state["org_names"] = org_names
        get_llm()
        get_embedder()
        try:
            yield
        finally:
            pool.close()
            redis_client.close()

    app = FastAPI(title="AegisLayer Platform", version="0.1.0", lifespan=lifespan)
    app.state.settings = cfg

    if cfg.guards.enforce_identity:
        app.add_middleware(IdentityMiddleware, jwt_secret=cfg.jwt_secret)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.include_router(control_router)

    @app.exception_handler(OrgContextError)
    async def handle_org_error(_: Request, exc: OrgContextError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=403)

    @app.exception_handler(PolicyViolationError)
    async def handle_policy_error(_: Request, exc: PolicyViolationError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=403)

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "profile": cfg.aegis_profile,
            "guards": asdict(cfg.guards),
            "embedder": get_embedder().name,
            "llm": get_llm().name,
        }

    @app.post("/login")
    def login(body: LoginRequest) -> dict[str, Any]:
        principal = authenticate_user(state["pool"], body.org_id, body.username, body.password)
        token = mint_login_token(
            org_id=principal.org_id,
            username=principal.username,
            role=principal.role,
            secret=cfg.jwt_secret,
        )
        return {"token": token, "org_id": principal.org_id, "role": principal.role}

    @app.post("/ask")
    def ask(body: AskRequest, principal: OrgPrincipal = Depends(resolve_principal)) -> JSONResponse:
        rid = uuid4().hex
        result = answer_question(
            pool=state["pool"],
            cache=state["cache"],
            retrieval=state["retrieval"],
            events=state["events"],
            egress=state["egress"],
            principal=principal,
            question=body.question,
            request_id=rid,
            settings=cfg,
            org_names=state.get("org_names", {}),
        )
        write_audit_log(
            pool=state["pool"],
            principal=principal,
            route="/ask",
            request_id=rid,
            message=f"Q: {body.question}\nA: {result['answer']}",
            settings=cfg,
            egress=state["egress"],
        )
        return JSONResponse(result, headers={"X-Request-ID": rid})

    @app.post("/agent")
    def agent(
        body: AgentRequest,
        request: Request,
        principal: OrgPrincipal = Depends(resolve_principal),
    ) -> JSONResponse:
        rid = uuid4().hex
        auth_hdr = request.headers.get("authorization", "")
        login_token = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else None
        result = run_agent(
            memory=state["memory"],
            events=state["events"],
            egress=state["egress"],
            principal=principal,
            message=body.message,
            conversation_id=body.conversation_id,
            request_id=rid,
            login_token=login_token,
            settings=cfg,
        )
        write_audit_log(
            pool=state["pool"],
            principal=principal,
            route="/agent",
            request_id=rid,
            message=f"U: {body.message}\nA: {result['answer']}",
            settings=cfg,
            egress=state["egress"],
        )
        return JSONResponse(result, headers={"X-Request-ID": rid})

    @app.post("/documents")
    def upload_document(body: DocumentIn, principal: OrgPrincipal = Depends(resolve_principal)) -> JSONResponse:
        rid = uuid4().hex
        res = ingest_document(
            pool=state["pool"],
            retrieval=state["retrieval"],
            events=state["events"],
            principal=principal,
            doc=body,
            request_id=rid,
        )
        return JSONResponse({"document": res, "request_id": rid}, headers={"X-Request-ID": rid})

    @app.get("/support/logs")
    def support_logs(
        org_id: str | None = Query(default=None),
        limit: int = Query(default=50),
        principal: OrgPrincipal = Depends(resolve_principal),
    ) -> JSONResponse:
        rid = uuid4().hex
        rows = read_audit_logs(
            pool=state["pool"],
            principal=principal,
            requested_org=org_id,
            limit=limit,
            settings=cfg,
        )
        return JSONResponse({"logs": rows, "request_id": rid}, headers={"X-Request-ID": rid})

    @app.get("/traces/{request_id}")
    def get_trace(request_id: str, principal: OrgPrincipal = Depends(resolve_principal)) -> dict[str, Any]:
        events = state["events"].read_trace(request_id, principal)
        if not events:
            raise HTTPException(status_code=404, detail="trace not found")
        return {"request_id": request_id, "events": events}

    return app


app = create_app()
