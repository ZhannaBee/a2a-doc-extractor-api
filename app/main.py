"""FastAPI + MCP dual-endpoint Micro-API server with RapidAPI & SQLite metering."""

from __future__ import annotations

import hmac
import time
from typing import Any, Dict, Optional

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse

from app.billing import AuthContext, AuthError, BillingStore, RateLimitError
from app.config import DEFAULT_PLANS, Settings
from app.extractor import (
    FetchError,
    UnsafeURLError,
    fetch_url_content,
    parse_html_document,
    parse_plain_text_document,
)
from app.mcp_handler import MCP_TOOLS, handle_mcp_request
from app.schemas import (
    ExtractRequest,
    ExtractResponse,
    IssueKeyRequest,
    IssueKeyResponse,
    TableExtractRequest,
    TableExtractResponse,
    UsageResponse,
)


MCP_PUBLIC_METHODS = frozenset(
    {
        "initialize",
        "ping",
        "tools/list",
        "resources/list",
        "prompts/list",
        "notifications/initialized",
        "notifications/cancelled",
    }
)


def _extract_bearer_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1].strip()
    return None


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    cfg = settings or Settings()
    store = BillingStore(cfg)

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Zero-LLM-cost deterministic Web/HTML/Text parser & lossless Table normalizer "
            "exposing both REST (RapidAPI-ready) and MCP JSON-RPC 2.0 A2A endpoints."
        ),
        docs_url="/docs",
        redoc_url="/redoc",
    )
    app.state.settings = cfg
    app.state.store = store

    def _authenticate(
        x_api_key: Optional[str],
        authorization: Optional[str],
        x_rapidapi_proxy_secret: Optional[str],
        x_rapidapi_user: Optional[str],
        x_rapidapi_subscription: Optional[str],
        *,
        consume_quota: bool = True,
    ) -> AuthContext:
        token = x_api_key or _extract_bearer_token(authorization)
        try:
            return store.authenticate_and_check_quota(
                api_key=token,
                rapidapi_proxy_secret=x_rapidapi_proxy_secret,
                rapidapi_user=x_rapidapi_user,
                rapidapi_subscription=x_rapidapi_subscription,
                consume_quota=consume_quota,
            )
        except AuthError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except RateLimitError as exc:
            retry_after = max(1, exc.reset_unix - int(time.time()))
            raise HTTPException(
                status_code=429,
                detail=str(exc),
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(exc.limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(exc.reset_unix),
                },
            ) from exc

    @app.get("/health", tags=["System"], operation_id="healthCheck")
    async def health() -> Dict[str, Any]:
        return {
            "status": "ok",
            "service": cfg.app_name,
            "version": cfg.app_version,
            "llm_marginal_cost_usd": 0.0,
            "protocols": ["rest", "mcp-jsonrpc-2.0"],
        }

    @app.get("/v1/pricing", tags=["Discovery"], operation_id="getPricing")
    async def pricing() -> Dict[str, Any]:
        return {
            "currency": "USD",
            "marginal_llm_cost_usd": 0.0,
            "plans": {
                name: {
                    "daily_limit": cfg.get_plan(name).daily_limit,
                    "price_per_1k_usd": cfg.get_plan(name).price_per_1k_usd,
                    "monthly_fee_usd": cfg.get_plan(name).monthly_fee_usd,
                }
                for name in DEFAULT_PLANS
            },
            "auth_methods": [
                "X-API-Key header",
                "Authorization: Bearer <api_key>",
                "RapidAPI X-RapidAPI-Proxy-Secret + X-RapidAPI-User + X-RapidAPI-Subscription",
            ],
        }

    @app.get("/.well-known/agent.json", tags=["Discovery"], operation_id="getAgentCard")
    async def agent_card() -> Dict[str, Any]:
        """A2A discovery card advertising REST + MCP capabilities and pricing."""
        return {
            "name": cfg.app_name,
            "version": cfg.app_version,
            "description": "Deterministic zero-LLM HTML/URL/Text to JSON + LLM Markdown & Table parser.",
            "endpoints": {
                "rest_extract": "/v1/extract",
                "rest_tables": "/v1/extract/tables",
                "mcp_jsonrpc": "/mcp",
                "openapi": "/openapi.json",
                "pricing": "/v1/pricing",
            },
            "mcp_tools": [t["name"] for t in MCP_TOOLS],
            "authentication": ["api_key", "rapidapi_proxy"],
        }

    @app.post("/v1/keys/issue", response_model=IssueKeyResponse, tags=["Billing"], operation_id="issueApiKey")
    async def issue_key(
        req: IssueKeyRequest,
        x_admin_secret: Optional[str] = Header(default=None, alias="X-Admin-Secret"),
    ) -> IssueKeyResponse:
        # Pro/Enterprise keys ALWAYS require valid X-Admin-Secret; free keys allowed self-serve if enabled
        requires_admin = req.plan != "free" or not cfg.allow_self_serve_free_keys
        if requires_admin:
            if not x_admin_secret or not hmac.compare_digest(x_admin_secret, cfg.admin_secret):
                raise HTTPException(status_code=403, detail="Valid X-Admin-Secret header required to issue this key tier.")

        issued = store.issue_api_key(label=req.label, plan=req.plan)
        return IssueKeyResponse(ok=True, **issued)

    @app.get("/v1/usage", response_model=UsageResponse, tags=["Billing"], operation_id="getUsage")
    async def get_usage(
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
        authorization: Optional[str] = Header(default=None, alias="Authorization"),
        x_rapidapi_proxy_secret: Optional[str] = Header(default=None, alias="X-RapidAPI-Proxy-Secret"),
        x_rapidapi_user: Optional[str] = Header(default=None, alias="X-RapidAPI-User"),
        x_rapidapi_subscription: Optional[str] = Header(default=None, alias="X-RapidAPI-Subscription"),
    ) -> UsageResponse:
        ctx = _authenticate(
            x_api_key,
            authorization,
            x_rapidapi_proxy_secret,
            x_rapidapi_user,
            x_rapidapi_subscription,
            consume_quota=False,
        )
        return UsageResponse(ok=True, **store.get_principal_usage(ctx))

    @app.get("/v1/admin/revenue", tags=["Admin"], operation_id="getAdminRevenue")
    async def admin_revenue(
        x_admin_secret: Optional[str] = Header(default=None, alias="X-Admin-Secret"),
    ) -> Dict[str, Any]:
        if not x_admin_secret or not hmac.compare_digest(x_admin_secret, cfg.admin_secret):
            raise HTTPException(status_code=403, detail="Invalid or missing X-Admin-Secret header.")
        return {"ok": True, "summary": store.get_admin_revenue_summary()}

    @app.post("/v1/extract", response_model=ExtractResponse, tags=["Extraction"], operation_id="extractDocument")
    async def extract_document(
        req: ExtractRequest,
        response: Response,
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
        authorization: Optional[str] = Header(default=None, alias="Authorization"),
        x_rapidapi_proxy_secret: Optional[str] = Header(default=None, alias="X-RapidAPI-Proxy-Secret"),
        x_rapidapi_user: Optional[str] = Header(default=None, alias="X-RapidAPI-User"),
        x_rapidapi_subscription: Optional[str] = Header(default=None, alias="X-RapidAPI-Subscription"),
    ) -> ExtractResponse:
        ctx = _authenticate(
            x_api_key,
            authorization,
            x_rapidapi_proxy_secret,
            x_rapidapi_user,
            x_rapidapi_subscription,
            consume_quota=True,
        )
        t0 = time.perf_counter()
        input_bytes = 0

        try:
            if req.url is not None:
                final_url, content_type, body = await fetch_url_content(
                    req.url,
                    timeout_sec=cfg.fetch_timeout_sec,
                    max_bytes=cfg.max_input_bytes,
                    user_agent=cfg.user_agent,
                )
                input_bytes = len(body.encode("utf-8", errors="ignore"))
                if "text/plain" in content_type:
                    doc = parse_plain_text_document(body, max_markdown_chars=req.max_markdown_chars)
                else:
                    doc = parse_html_document(
                        body,
                        source_type="url",
                        source_url=final_url,
                        include_tables=req.include_tables,
                        include_links=req.include_links,
                        max_markdown_chars=req.max_markdown_chars,
                    )
            elif req.html is not None:
                input_bytes = len(req.html.encode("utf-8", errors="ignore"))
                if input_bytes > cfg.max_input_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Input HTML exceeds maximum allowed size of {cfg.max_input_bytes} bytes.",
                    )
                doc = parse_html_document(
                    req.html,
                    source_type="html",
                    include_tables=req.include_tables,
                    include_links=req.include_links,
                    max_markdown_chars=req.max_markdown_chars,
                )
            else:
                assert req.text is not None
                input_bytes = len(req.text.encode("utf-8", errors="ignore"))
                if input_bytes > cfg.max_input_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Input text exceeds maximum allowed size of {cfg.max_input_bytes} bytes.",
                    )
                doc = parse_plain_text_document(req.text, max_markdown_chars=req.max_markdown_chars)
        except UnsafeURLError as exc:
            duration_ms = (time.perf_counter() - t0) * 1000.0
            store.record_usage(
                ctx, endpoint="/v1/extract", protocol="rest", status_code=400, billable=False, duration_ms=duration_ms
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FetchError as exc:
            duration_ms = (time.perf_counter() - t0) * 1000.0
            store.record_usage(
                ctx, endpoint="/v1/extract", protocol="rest", status_code=502, billable=False, duration_ms=duration_ms
            )
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        output_bytes = len(doc.model_dump_json().encode("utf-8"))
        duration_ms = (time.perf_counter() - t0) * 1000.0
        store.record_usage(
            ctx,
            endpoint="/v1/extract",
            protocol="rest",
            status_code=200,
            billable=True,
            input_bytes=input_bytes,
            output_bytes=output_bytes,
            duration_ms=duration_ms,
        )

        for h_k, h_v in ctx.rate_limit_headers().items():
            response.headers[h_k] = h_v

        return ExtractResponse(
            ok=True,
            document=doc,
            metering={
                "plan": ctx.plan,
                "used_today": ctx.used_today,
                "daily_limit": ctx.daily_limit,
                "remaining_today": ctx.remaining_today,
                "estimated_cost_usd": ctx.price_per_call_usd,
                "duration_ms": round(duration_ms, 2),
            },
        )

    @app.post(
        "/v1/extract/tables",
        response_model=TableExtractResponse,
        tags=["Extraction"],
        operation_id="extractTables",
    )
    async def extract_tables(
        req: TableExtractRequest,
        response: Response,
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
        authorization: Optional[str] = Header(default=None, alias="Authorization"),
        x_rapidapi_proxy_secret: Optional[str] = Header(default=None, alias="X-RapidAPI-Proxy-Secret"),
        x_rapidapi_user: Optional[str] = Header(default=None, alias="X-RapidAPI-User"),
        x_rapidapi_subscription: Optional[str] = Header(default=None, alias="X-RapidAPI-Subscription"),
    ) -> TableExtractResponse:
        ctx = _authenticate(
            x_api_key,
            authorization,
            x_rapidapi_proxy_secret,
            x_rapidapi_user,
            x_rapidapi_subscription,
            consume_quota=True,
        )
        t0 = time.perf_counter()
        input_bytes = 0

        try:
            if req.url is not None:
                final_url, _, body = await fetch_url_content(
                    req.url,
                    timeout_sec=cfg.fetch_timeout_sec,
                    max_bytes=cfg.max_input_bytes,
                    user_agent=cfg.user_agent,
                )
                input_bytes = len(body.encode("utf-8", errors="ignore"))
                doc = parse_html_document(body, source_type="url", source_url=final_url, include_tables=True, include_links=False)
                src_type = "url"
            else:
                assert req.html is not None
                input_bytes = len(req.html.encode("utf-8", errors="ignore"))
                if input_bytes > cfg.max_input_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Input HTML exceeds maximum allowed size of {cfg.max_input_bytes} bytes.",
                    )
                doc = parse_html_document(req.html, source_type="html", include_tables=True, include_links=False)
                src_type = "html"
        except UnsafeURLError as exc:
            store.record_usage(
                ctx, endpoint="/v1/extract/tables", protocol="rest", status_code=400, billable=False, duration_ms=(time.perf_counter() - t0) * 1000.0
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except FetchError as exc:
            store.record_usage(
                ctx, endpoint="/v1/extract/tables", protocol="rest", status_code=502, billable=False, duration_ms=(time.perf_counter() - t0) * 1000.0
            )
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        duration_ms = (time.perf_counter() - t0) * 1000.0
        resp_obj = TableExtractResponse(
            ok=True,
            source_type=src_type,
            source_url=doc.source_url,
            table_count=len(doc.tables),
            tables=doc.tables,
            metering={
                "plan": ctx.plan,
                "used_today": ctx.used_today,
                "daily_limit": ctx.daily_limit,
                "remaining_today": ctx.remaining_today,
                "estimated_cost_usd": ctx.price_per_call_usd,
                "duration_ms": round(duration_ms, 2),
            },
        )
        store.record_usage(
            ctx,
            endpoint="/v1/extract/tables",
            protocol="rest",
            status_code=200,
            billable=True,
            input_bytes=input_bytes,
            output_bytes=len(resp_obj.model_dump_json().encode("utf-8")),
            duration_ms=duration_ms,
        )
        for h_k, h_v in ctx.rate_limit_headers().items():
            response.headers[h_k] = h_v
        return resp_obj

    @app.post("/mcp", tags=["MCP A2A"], operation_id="mcpJsonRpc")
    async def mcp_endpoint(
        request: Request,
        x_api_key: Optional[str] = Header(default=None, alias="X-API-Key"),
        authorization: Optional[str] = Header(default=None, alias="Authorization"),
        x_rapidapi_proxy_secret: Optional[str] = Header(default=None, alias="X-RapidAPI-Proxy-Secret"),
        x_rapidapi_user: Optional[str] = Header(default=None, alias="X-RapidAPI-User"),
        x_rapidapi_subscription: Optional[str] = Header(default=None, alias="X-RapidAPI-Subscription"),
    ) -> JSONResponse:
        try:
            payload = await request.json()
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid JSON"}},
            )
        if not isinstance(payload, dict):
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC request object"}},
            )

        method = payload.get("method")
        tool_name = (payload.get("params") or {}).get("name") if isinstance(payload.get("params"), dict) else None
        # MCP handshake/discovery methods are public so remote registries and clients can
        # inspect the server without credentials. Real tool execution stays authenticated.
        is_public = isinstance(method, str) and (
            method in MCP_PUBLIC_METHODS or method.startswith("notifications/")
        )
        is_notification = "id" not in payload

        if is_public:
            rpc_response = await handle_mcp_request(payload, ctx=None, store=store, settings=cfg)
            if is_notification:
                # JSON-RPC notifications get no response body.
                return Response(status_code=202)
            return JSONResponse(content=rpc_response)

        # Only billable extraction tool calls consume daily quota; check_quota requires auth but doesn't burn quota
        consume_quota = method == "tools/call" and tool_name in ("extract_document", "extract_tables")

        ctx = _authenticate(
            x_api_key,
            authorization,
            x_rapidapi_proxy_secret,
            x_rapidapi_user,
            x_rapidapi_subscription,
            consume_quota=consume_quota,
        )
        rpc_response = await handle_mcp_request(payload, ctx=ctx, store=store, settings=cfg)
        return JSONResponse(content=rpc_response, headers=ctx.rate_limit_headers())

    def custom_openapi() -> Dict[str, Any]:
        if app.openapi_schema:
            return app.openapi_schema
        schema = get_openapi(
            title=app.title,
            version=app.version,
            description=app.description,
            routes=app.routes,
        )
        schema.setdefault("components", {})["securitySchemes"] = {
            "ApiKeyAuth": {
                "type": "apiKey",
                "in": "header",
                "name": "X-API-Key",
                "description": "Direct API key issued via /v1/keys/issue",
            },
            "RapidAPIProxySecret": {
                "type": "apiKey",
                "in": "header",
                "name": "X-RapidAPI-Proxy-Secret",
                "description": "RapidAPI verified proxy secret header",
            },
        }
        schema["servers"] = [
            {"url": "https://cleanparse-a2a-api.onrender.com", "description": "Production (Render)"},
            {"url": "http://localhost:8000", "description": "Local development"},
        ]
        app.openapi_schema = schema
        return schema

    app.openapi = custom_openapi  # type: ignore[method-assign]
    return app


app = create_app()
