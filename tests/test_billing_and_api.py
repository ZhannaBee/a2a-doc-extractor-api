"""End-to-end tests for REST, MCP dual endpoint, SQLite metering, RapidAPI auth, rate limits, and deployment configs."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
import yaml
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.config import Settings
from app.main import create_app
from scripts.export_openapi import validate_openapi_spec


SAMPLE_HTML = """
<html><head><title>Pricing Matrix</title></head>
<body><main>
  <h1>Plans</h1>
  <table>
    <tr><th>Tier</th><th>Price</th></tr>
    <tr><td>Free</td><td>$0</td></tr>
    <tr><td>Pro</td><td>$9.99</td></tr>
  </table>
</main></body></html>
"""


@pytest.fixture()
def test_env(tmp_path: Path):
    settings = Settings(
        db_path=tmp_path / "test_metering.db",
        rapidapi_proxy_secret="rapid-secret-xyz",
        admin_secret="super-admin-secret",
        allow_self_serve_free_keys=True,
        free_daily_limit=3,
        max_input_bytes=50_000,
    )
    app = create_app(settings)
    client = TestClient(app)
    return client, settings, app


def test_public_discovery_and_health_endpoints(test_env) -> None:
    client, _, _ = test_env
    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["llm_marginal_cost_usd"] == 0.0

    r_price = client.get("/v1/pricing")
    assert r_price.status_code == 200
    assert r_price.json()["plans"]["free"]["daily_limit"] == 3

    r_agent = client.get("/.well-known/agent.json")
    assert r_agent.status_code == 200
    assert r_agent.json()["endpoints"]["mcp_jsonrpc"] == "/mcp"
    assert "extract_document" in r_agent.json()["mcp_tools"]


def test_auth_failures_and_key_revocation(test_env) -> None:
    client, _, app = test_env

    # 1. Missing credentials -> 401
    r_no_auth = client.post("/v1/extract", json={"html": SAMPLE_HTML})
    assert r_no_auth.status_code == 401

    # 2. Invalid API key -> 401
    r_bad_key = client.post("/v1/extract", json={"html": SAMPLE_HTML}, headers={"X-API-Key": "sk_free_invalid"})
    assert r_bad_key.status_code == 401

    # 3. Forged RapidAPI proxy secret -> 401
    r_bad_rapid = client.post(
        "/v1/extract",
        json={"html": SAMPLE_HTML},
        headers={"X-RapidAPI-Proxy-Secret": "wrong-secret", "X-RapidAPI-User": "hacker"},
    )
    assert r_bad_rapid.status_code == 401

    # 4. Pro key issuance without admin secret -> 403
    r_pro_forbid = client.post("/v1/keys/issue", json={"label": "agent-pro", "plan": "pro"})
    assert r_pro_forbid.status_code == 403

    # 5. Admin revenue endpoint with wrong secret -> 403
    r_rev_forbid = client.get("/v1/admin/revenue", headers={"X-Admin-Secret": "nope"})
    assert r_rev_forbid.status_code == 403

    # 6. Revoked key -> 401
    issued = client.post("/v1/keys/issue", json={"label": "temp-agent", "plan": "free"}).json()
    raw_key = issued["api_key"]
    assert app.state.store.revoke_api_key(raw_key) is True
    r_revoked = client.post("/v1/extract", json={"html": SAMPLE_HTML}, headers={"Authorization": f"Bearer {raw_key}"})
    assert r_revoked.status_code == 401
    assert "revoked" in r_revoked.json()["detail"].lower()


def test_free_tier_rate_limit_and_sqlite_key_hashing(test_env) -> None:
    client, settings, _ = test_env

    issued = client.post("/v1/keys/issue", json={"label": "free-bot", "plan": "free"}).json()
    api_key = issued["api_key"]
    assert api_key.startswith("sk_free_")
    assert issued["daily_limit"] == 3

    # Confirm raw plaintext key is NEVER stored in SQLite
    conn = sqlite3.connect(str(settings.db_path))
    rows = conn.execute("SELECT key_hash, key_prefix FROM api_keys").fetchall()
    conn.close()
    assert len(rows) == 1
    assert rows[0][0] != api_key
    assert len(rows[0][0]) == 64  # SHA-256 hex

    # Calls 1, 2, 3 succeed (daily_limit=3)
    for expected_rem in (2, 1, 0):
        resp = client.post("/v1/extract", json={"html": SAMPLE_HTML}, headers={"X-API-Key": api_key})
        assert resp.status_code == 200
        assert resp.headers["X-RateLimit-Limit"] == "3"
        assert resp.headers["X-RateLimit-Remaining"] == str(expected_rem)
        assert resp.json()["document"]["tables"][0]["row_count"] == 2

    # Call 4 blocked with 429 Too Many Requests
    blocked = client.post("/v1/extract", json={"html": SAMPLE_HTML}, headers={"X-API-Key": api_key})
    assert blocked.status_code == 429
    assert "Retry-After" in blocked.headers
    assert blocked.headers["X-RateLimit-Remaining"] == "0"

    # Usage endpoint still works without consuming quota
    usage = client.get("/v1/usage", headers={"X-API-Key": api_key}).json()
    assert usage["used_today"] == 3
    assert usage["remaining_today"] == 0


def test_rapidapi_proxy_billing_and_revenue_metering(test_env) -> None:
    client, _, _ = test_env

    rapid_headers = {
        "X-RapidAPI-Proxy-Secret": "rapid-secret-xyz",
        "X-RapidAPI-User": "enterprise-buyer-42",
        "X-RapidAPI-Subscription": "PRO",
    }

    # 2 REST calls via RapidAPI PRO ($2/1k = $0.002 each)
    r1 = client.post("/v1/extract", json={"html": SAMPLE_HTML}, headers=rapid_headers)
    assert r1.status_code == 200
    assert r1.headers["X-Plan-Tier"] == "pro"
    assert r1.json()["metering"]["estimated_cost_usd"] == pytest.approx(0.002)

    r2 = client.post("/v1/extract/tables", json={"html": SAMPLE_HTML}, headers=rapid_headers)
    assert r2.status_code == 200
    assert r2.json()["table_count"] == 1
    assert r2.json()["tables"][0]["records"][1] == {"Tier": "Pro", "Price": "$9.99"}

    # Check admin SQLite revenue aggregation
    rev = client.get("/v1/admin/revenue", headers={"X-Admin-Secret": "super-admin-secret"}).json()
    summary = rev["summary"]
    assert summary["billable_requests"] == 2
    assert summary["estimated_revenue_usd"] == pytest.approx(0.004, abs=1e-6)
    assert summary["marginal_llm_cost_usd"] == 0.0
    assert summary["breakdown"][0]["auth_source"] == "rapidapi"
    assert summary["breakdown"][0]["plan"] == "pro"


def test_url_fetch_mock_ssrf_and_payload_limits(test_env) -> None:
    client, _, _ = test_env
    key = client.post(
        "/v1/keys/issue",
        json={"label": "pro-agent", "plan": "pro"},
        headers={"X-Admin-Secret": "super-admin-secret"},
    ).json()["api_key"]
    headers = {"X-API-Key": key}

    # SSRF blocked with 400 and NOT billed
    r_ssrf = client.post("/v1/extract", json={"url": "http://169.254.169.254/latest/meta-data/"}, headers=headers)
    assert r_ssrf.status_code == 400
    assert client.get("/v1/usage", headers=headers).json()["used_today"] == 0

    # Oversized HTML blocked with 413
    r_big = client.post("/v1/extract", json={"html": "A" * 60_000}, headers=headers)
    assert r_big.status_code == 413

    # Dual source rejected with 422
    r_both = client.post("/v1/extract", json={"html": "<p>a</p>", "text": "b"}, headers=headers)
    assert r_both.status_code == 422

    # Mocked public URL extraction succeeds
    mock_fetch = AsyncMock(return_value=("https://example.com/pricing", "text/html; charset=utf-8", SAMPLE_HTML))
    with patch("app.main.fetch_url_content", mock_fetch):
        r_url = client.post("/v1/extract", json={"url": "https://example.com/pricing"}, headers=headers)
    assert r_url.status_code == 200
    assert r_url.json()["document"]["source_type"] == "url"
    assert r_url.json()["document"]["metadata"]["title"] == "Pricing Matrix"
    assert client.get("/v1/usage", headers=headers).json()["used_today"] == 1


def test_mcp_unauthenticated_handshake_allowed_tool_calls_blocked(test_env) -> None:
    """Remote registries (Glama, mcp.so, ...) probe /mcp without credentials."""
    client, _, _ = test_env

    # initialize / ping / tools/list answer without any auth headers
    r_init = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert r_init.status_code == 200
    assert r_init.json()["result"]["protocolVersion"] == "2024-11-05"
    assert r_init.json()["result"]["serverInfo"]["name"]

    r_ping = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert r_ping.status_code == 200
    assert r_ping.json()["result"] == {}

    r_list = client.post("/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert r_list.status_code == 200
    assert {t["name"] for t in r_list.json()["result"]["tools"]} == {
        "extract_document",
        "extract_tables",
        "check_quota",
    }

    # notifications/initialized is a notification: accepted with no body
    r_note = client.post("/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"})
    assert r_note.status_code == 202
    assert r_note.text == ""

    # Tool execution still requires credentials
    for tool in ("extract_document", "extract_tables", "check_quota"):
        r_call = client.post(
            "/mcp",
            json={
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": tool, "arguments": {"html": SAMPLE_HTML}},
            },
        )
        assert r_call.status_code == 401

    # Unknown methods and non-RPC bodies still do not get through unauthenticated
    r_unknown = client.post("/mcp", json={"jsonrpc": "2.0", "id": 11, "method": "unknown/method"})
    assert r_unknown.status_code == 401

    # Unauthenticated discovery burns no quota and creates no usage rows
    conn = sqlite3.connect(str(test_env[1].db_path))
    assert conn.execute("SELECT COUNT(*) FROM usage_logs").fetchone()[0] == 0
    conn.close()


def test_mcp_dual_endpoint_jsonrpc_and_quota_parity(test_env) -> None:
    client, _, _ = test_env
    key = client.post("/v1/keys/issue", json={"label": "mcp-agent", "plan": "free"}).json()["api_key"]
    headers = {"X-API-Key": key}

    # Unauthenticated tool execution blocked with 401
    r_unauth = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "extract_document", "arguments": {"text": "hi"}}},
    )
    assert r_unauth.status_code == 401

    # initialize & tools/list do NOT consume daily quota
    r_init = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}, headers=headers)
    assert r_init.status_code == 200
    assert r_init.json()["result"]["protocolVersion"] == "2024-11-05"

    r_list = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers)
    assert r_list.status_code == 200
    tool_names = [t["name"] for t in r_list.json()["result"]["tools"]]
    assert set(tool_names) == {"extract_document", "extract_tables", "check_quota"}

    # tools/call extract_document (call 1/3)
    r_doc = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "extract_document", "arguments": {"html": SAMPLE_HTML}},
        },
        headers=headers,
    )
    assert r_doc.status_code == 200
    res_doc = r_doc.json()["result"]
    assert res_doc["isError"] is False
    assert res_doc["structuredContent"]["metadata"]["title"] == "Pricing Matrix"
    assert "# Plans" in res_doc["content"][0]["text"]
    assert "| Pro | $9.99 |" in res_doc["content"][0]["text"]
    assert res_doc["structuredContent"]["tables"][0]["row_count"] == 2

    # tools/call extract_tables (call 2/3)
    r_tbl = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "extract_tables", "arguments": {"html": SAMPLE_HTML}},
        },
        headers=headers,
    )
    assert r_tbl.status_code == 200
    assert r_tbl.json()["result"]["structuredContent"]["table_count"] == 1

    # tools/call check_quota (non-billable)
    r_q = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "check_quota", "arguments": {}}},
        headers=headers,
    )
    assert r_q.status_code == 200
    assert r_q.json()["result"]["structuredContent"]["used_today"] == 2

    # Call 3/3 succeeds, Call 4/3 hits 429 rate limit on /mcp too!
    r_3 = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "extract_document", "arguments": {"text": "Simple note"}},
        },
        headers=headers,
    )
    assert r_3.status_code == 200

    r_4 = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "extract_document", "arguments": {"text": "Over limit"}},
        },
        headers=headers,
    )
    assert r_4.status_code == 429

    # Unknown JSON-RPC method -> -32601
    r_unk = client.post("/mcp", json={"jsonrpc": "2.0", "id": 8, "method": "unknown/method"}, headers=headers)
    assert r_unk.status_code == 200
    assert r_unk.json()["error"]["code"] == -32601


def test_openapi_spec_and_deployment_manifests(test_env) -> None:
    _, _, app = test_env
    spec = app.openapi()
    validate_openapi_spec(spec)

    # Verify Dockerfile exists & contains non-root user + uvicorn + healthcheck
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "uvicorn app.main:app" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "USER appuser" in dockerfile

    # Verify render.yaml parses cleanly as valid YAML with free web service + RapidAPI secret env
    render_cfg = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))
    svc = render_cfg["services"][0]
    assert svc["type"] == "web"
    assert svc["plan"] == "free"
    assert svc["healthCheckPath"] == "/health"
    env_keys = {e["key"] for e in svc["envVars"]}
    assert {"RAPIDAPI_PROXY_SECRET", "ADMIN_SECRET", "FREE_DAILY_LIMIT"}.issubset(env_keys)


def test_mcp_tools_list_exposes_explicit_annotations(test_env) -> None:
    """MCP directory audits require all four boolean hints on every tool."""
    client, _, _ = test_env

    r_list = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert r_list.status_code == 200
    tools = {t["name"]: t for t in r_list.json()["result"]["tools"]}
    assert set(tools) == {"extract_document", "extract_tables", "check_quota"}

    hint_keys = {"readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"}
    for name, tool in tools.items():
        annotations = tool.get("annotations")
        assert isinstance(annotations, dict), f"{name} has no annotations object"
        assert hint_keys.issubset(annotations), f"{name} is missing hints: {hint_keys - set(annotations)}"
        for key in hint_keys:
            assert isinstance(annotations[key], bool), f"{name}.{key} must be a boolean"

    # Extractor tools read public web pages: read-only and open-world, but not destructive.
    for name in ("extract_document", "extract_tables"):
        assert tools[name]["annotations"] == {
            "title": tools[name]["annotations"]["title"],
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        }

    # check_quota only reads this server's local metering state: closed world.
    assert tools["check_quota"]["annotations"] == {
        "title": tools["check_quota"]["annotations"]["title"],
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
