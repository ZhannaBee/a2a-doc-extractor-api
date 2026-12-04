"""Model Context Protocol (MCP) JSON-RPC 2.0 handler sharing the extractor & billing gate."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

from app.billing import AuthContext, BillingStore
from app.config import Settings
from app.extractor import (
    FetchError,
    UnsafeURLError,
    fetch_url_content,
    parse_html_document,
    parse_plain_text_document,
)

MCP_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "extract_document",
        "description": (
            "Extract clean LLM-ready Markdown, normalized JSON metadata, headings, links, "
            "and structured tables from a public URL, raw HTML, or plain text with zero LLM cost."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public HTTP(S) URL to fetch and parse."},
                "html": {"type": "string", "description": "Raw HTML string to parse."},
                "text": {"type": "string", "description": "Plain text to normalize."},
                "include_tables": {"type": "boolean", "default": True},
                "include_links": {"type": "boolean", "default": True},
                "max_markdown_chars": {"type": "integer", "default": 100000},
            },
        },
        "annotations": {
            "title": "Extract Document",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "extract_tables",
        "description": (
            "Extract lossless 2D HTML tables (resolving colspan/rowspan) as structured JSON records "
            "and GitHub-Flavored Markdown tables."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public HTTP(S) URL to fetch."},
                "html": {"type": "string", "description": "Raw HTML string containing tables."},
            },
        },
        "annotations": {
            "title": "Extract Tables",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "check_quota",
        "description": "Check remaining daily API quota, plan tier, and metering summary for the caller.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {
            "title": "Check Quota",
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


def _rpc_ok(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _rpc_err(req_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


async def handle_mcp_request(
    payload: Dict[str, Any],
    *,
    ctx: Optional[AuthContext],
    store: BillingStore,
    settings: Settings,
) -> Dict[str, Any]:
    """Process a single MCP JSON-RPC 2.0 request.

    ``ctx`` is ``None`` for unauthenticated discovery/handshake methods
    (``initialize``, ``tools/list``, ``ping``, notifications); every method that
    reads usage or runs a tool requires an authenticated context.
    """
    req_id = payload.get("id")
    method = payload.get("method")
    params = payload.get("params") or {}

    if payload.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return _rpc_err(req_id, -32600, "Invalid JSON-RPC 2.0 Request.")

    if method == "initialize":
        return _rpc_ok(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": settings.app_name, "version": settings.app_version},
            },
        )

    if method in ("notifications/initialized", "ping"):
        return _rpc_ok(req_id, {})

    if method == "tools/list":
        return _rpc_ok(req_id, {"tools": MCP_TOOLS})

    if method != "tools/call":
        return _rpc_err(req_id, -32601, f"Method not found: {method}")

    tool_name = params.get("name")
    args = params.get("arguments") or {}
    if not isinstance(args, dict):
        return _rpc_err(req_id, -32602, "Tool arguments must be a JSON object.")

    t0 = time.perf_counter()

    if tool_name == "check_quota":
        assert ctx is not None  # tools/call always authenticates
        usage = store.get_principal_usage(ctx)
        return _rpc_ok(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(usage, ensure_ascii=False, indent=2)}],
                "structuredContent": usage,
                "isError": False,
            },
        )

    if tool_name not in ("extract_document", "extract_tables"):
        return _rpc_err(req_id, -32602, f"Unknown MCP tool: {tool_name}")

    assert ctx is not None  # tools/call always authenticates

    url = args.get("url")
    html = args.get("html")
    text = args.get("text")
    provided = [k for k, v in (("url", url), ("html", html), ("text", text)) if v and str(v).strip()]
    if len(provided) != 1:
        return _rpc_err(req_id, -32602, "Provide exactly one of 'url', 'html', or 'text'.")
    if tool_name == "extract_tables" and provided[0] == "text":
        return _rpc_err(req_id, -32602, "'extract_tables' requires 'url' or 'html'.")

    input_bytes = 0
    try:
        if provided[0] == "url":
            final_url, content_type, body = await fetch_url_content(
                str(url),
                timeout_sec=settings.fetch_timeout_sec,
                max_bytes=settings.max_input_bytes,
                user_agent=settings.user_agent,
            )
            input_bytes = len(body.encode("utf-8", errors="ignore"))
            if "text/plain" in content_type and tool_name == "extract_document":
                doc = parse_plain_text_document(body, max_markdown_chars=int(args.get("max_markdown_chars", 100_000)))
            else:
                doc = parse_html_document(
                    body,
                    source_type="url",
                    source_url=final_url,
                    include_tables=bool(args.get("include_tables", True)),
                    include_links=bool(args.get("include_links", True)),
                    max_markdown_chars=int(args.get("max_markdown_chars", 100_000)),
                )
        elif provided[0] == "html":
            raw_html = str(html)
            input_bytes = len(raw_html.encode("utf-8", errors="ignore"))
            if input_bytes > settings.max_input_bytes:
                return _rpc_err(req_id, -32602, f"HTML payload exceeds max limit ({settings.max_input_bytes} bytes).")
            doc = parse_html_document(
                raw_html,
                source_type="html",
                include_tables=bool(args.get("include_tables", True)),
                include_links=bool(args.get("include_links", True)),
                max_markdown_chars=int(args.get("max_markdown_chars", 100_000)),
            )
        else:
            raw_text = str(text)
            input_bytes = len(raw_text.encode("utf-8", errors="ignore"))
            if input_bytes > settings.max_input_bytes:
                return _rpc_err(req_id, -32602, f"Text payload exceeds max limit ({settings.max_input_bytes} bytes).")
            doc = parse_plain_text_document(
                raw_text,
                max_markdown_chars=int(args.get("max_markdown_chars", 100_000)),
            )
    except UnsafeURLError as exc:
        duration_ms = (time.perf_counter() - t0) * 1000.0
        store.record_usage(
            ctx, endpoint=f"/mcp:{tool_name}", protocol="mcp", status_code=400, billable=False, duration_ms=duration_ms
        )
        return _rpc_ok(
            req_id,
            {"content": [{"type": "text", "text": f"Blocked unsafe URL: {exc}"}], "isError": True},
        )
    except FetchError as exc:
        duration_ms = (time.perf_counter() - t0) * 1000.0
        store.record_usage(
            ctx, endpoint=f"/mcp:{tool_name}", protocol="mcp", status_code=502, billable=False, duration_ms=duration_ms
        )
        return _rpc_ok(
            req_id,
            {"content": [{"type": "text", "text": f"Fetch failed: {exc}"}], "isError": True},
        )

    if tool_name == "extract_tables":
        structured = {
            "source_type": doc.source_type,
            "source_url": doc.source_url,
            "table_count": len(doc.tables),
            "tables": [t.model_dump() for t in doc.tables],
        }
        text_out = "\n\n".join(t.markdown for t in doc.tables) if doc.tables else "No tables found."
    else:
        structured = doc.model_dump()
        text_out = doc.markdown

    serialized = json.dumps(structured, ensure_ascii=False)
    duration_ms = (time.perf_counter() - t0) * 1000.0
    store.record_usage(
        ctx,
        endpoint=f"/mcp:{tool_name}",
        protocol="mcp",
        status_code=200,
        billable=True,
        input_bytes=input_bytes,
        output_bytes=len(serialized.encode("utf-8")),
        duration_ms=duration_ms,
    )

    return _rpc_ok(
        req_id,
        {
            "content": [{"type": "text", "text": text_out}],
            "structuredContent": structured,
            "isError": False,
        },
    )
