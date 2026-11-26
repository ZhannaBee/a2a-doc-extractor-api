#!/usr/bin/env python3
"""Export and validate RapidAPI-ready OpenAPI specification JSON."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.config import Settings
from app.main import create_app


def validate_openapi_spec(spec: dict) -> None:
    assert str(spec.get("openapi", "")).startswith("3."), "OpenAPI 3.x required"
    assert spec.get("info", {}).get("title"), "Missing info.title"
    assert spec.get("info", {}).get("version"), "Missing info.version"
    assert spec.get("servers"), "Missing servers list for RapidAPI"

    sec_schemes = spec.get("components", {}).get("securitySchemes", {})
    assert "ApiKeyAuth" in sec_schemes, "Missing ApiKeyAuth security scheme"
    assert "RapidAPIProxySecret" in sec_schemes, "Missing RapidAPIProxySecret security scheme"

    paths = spec.get("paths", {})
    required_paths = [
        "/health",
        "/v1/pricing",
        "/.well-known/agent.json",
        "/v1/extract",
        "/v1/extract/tables",
        "/v1/keys/issue",
        "/v1/usage",
        "/v1/admin/revenue",
        "/mcp",
    ]
    for p in required_paths:
        assert p in paths, f"Missing required OpenAPI path: {p}"

    # Verify every operation has a unique operationId
    op_ids = set()
    for p, methods in paths.items():
        for m, detail in methods.items():
            if not isinstance(detail, dict):
                continue
            op_id = detail.get("operationId")
            assert op_id, f"Missing operationId for {m.upper()} {p}"
            assert op_id not in op_ids, f"Duplicate operationId: {op_id}"
            op_ids.add(op_id)


def main() -> int:
    out_path = ROOT / "artifacts" / "openapi_rapidapi.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    app = create_app(Settings(db_path=ROOT / "data" / "openapi_export_tmp.db"))
    spec = app.openapi()
    validate_openapi_spec(spec)
    out_path.write_text(json.dumps(spec, indent=2, ensure_ascii=False), encoding="utf-8")
    # Clean up temporary db created during schema export
    tmp_db = ROOT / "data" / "openapi_export_tmp.db"
    for suffix in ("", "-wal", "-shm"):
        f = Path(str(tmp_db) + suffix)
        if f.exists():
            f.unlink()

    print(f"[OpenAPI OK] Exported & validated {len(spec['paths'])} paths -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
