"""SQLite-backed API key management, RapidAPI proxy auth, daily rate limiting, and revenue metering."""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from app.config import RAPIDAPI_SUBSCRIPTION_MAP, Settings


class AuthError(Exception):
    """Raised when API key or RapidAPI proxy authentication fails (HTTP 401)."""


class RateLimitError(Exception):
    """Raised when a principal exceeds their UTC daily quota (HTTP 429)."""

    def __init__(self, message: str, *, limit: int, used: int, reset_unix: int) -> None:
        super().__init__(message)
        self.limit = limit
        self.used = used
        self.reset_unix = reset_unix


@dataclass(frozen=True)
class AuthContext:
    principal_id: str
    auth_source: str  # "api_key" | "rapidapi"
    plan: str
    daily_limit: int
    price_per_call_usd: float
    used_today: int
    remaining_today: int
    reset_unix: int

    def rate_limit_headers(self) -> Dict[str, str]:
        return {
            "X-RateLimit-Limit": str(self.daily_limit),
            "X-RateLimit-Remaining": str(max(0, self.remaining_today)),
            "X-RateLimit-Reset": str(self.reset_unix),
            "X-Plan-Tier": self.plan,
            "X-Estimated-Cost-USD": f"{self.price_per_call_usd:.6f}",
        }


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _utc_day_and_reset(now_utc: Optional[dt.datetime] = None) -> tuple[str, int]:
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    day_str = now.strftime("%Y-%m-%d")
    next_midnight = dt.datetime(now.year, now.month, now.day, tzinfo=dt.timezone.utc) + dt.timedelta(days=1)
    return day_str, int(next_midnight.timestamp())


class BillingStore:
    """Thread-safe SQLite store for API keys, UTC daily rate limits, and revenue metering."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.db_path: Path = settings.db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS api_keys (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key_hash TEXT NOT NULL UNIQUE,
                    key_prefix TEXT NOT NULL,
                    label TEXT NOT NULL,
                    plan TEXT NOT NULL,
                    daily_limit INTEGER NOT NULL,
                    price_per_1k_usd REAL NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS usage_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    day_utc TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    auth_source TEXT NOT NULL,
                    plan TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    status_code INTEGER NOT NULL,
                    billable INTEGER NOT NULL DEFAULT 1,
                    input_bytes INTEGER NOT NULL DEFAULT 0,
                    output_bytes INTEGER NOT NULL DEFAULT 0,
                    duration_ms REAL NOT NULL DEFAULT 0.0,
                    estimated_revenue_usd REAL NOT NULL DEFAULT 0.0
                );

                CREATE INDEX IF NOT EXISTS idx_usage_principal_day
                    ON usage_logs (principal_id, day_utc, billable);
                CREATE INDEX IF NOT EXISTS idx_usage_day
                    ON usage_logs (day_utc);
                """
            )

    def issue_api_key(self, label: str, plan: str = "free") -> Dict[str, Any]:
        plan_cfg = self.settings.get_plan(plan)
        prefix_tag = "sk_free_" if plan_cfg.name == "free" else "sk_live_"
        raw_key = prefix_tag + secrets.token_urlsafe(24)
        key_hash = _hash_key(raw_key)
        key_prefix = raw_key[:14]
        created_at = dt.datetime.now(dt.timezone.utc).isoformat()

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO api_keys (key_hash, key_prefix, label, plan, daily_limit, price_per_1k_usd, is_active, created_at_utc)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    key_hash,
                    key_prefix,
                    label,
                    plan_cfg.name,
                    plan_cfg.daily_limit,
                    plan_cfg.price_per_1k_usd,
                    created_at,
                ),
            )

        return {
            "api_key": raw_key,
            "key_prefix": key_prefix,
            "label": label,
            "plan": plan_cfg.name,
            "daily_limit": plan_cfg.daily_limit,
            "price_per_1k_usd": plan_cfg.price_per_1k_usd,
        }

    def revoke_api_key(self, raw_key: str) -> bool:
        key_hash = _hash_key(raw_key)
        with self._lock, self._connect() as conn:
            cur = conn.execute("UPDATE api_keys SET is_active = 0 WHERE key_hash = ?", (key_hash,))
            return cur.rowcount > 0

    def _count_used_today(self, conn: sqlite3.Connection, principal_id: str, day_utc: str) -> int:
        row = conn.execute(
            """
            SELECT COUNT(*) AS cnt
            FROM usage_logs
            WHERE principal_id = ? AND day_utc = ? AND billable = 1
            """,
            (principal_id, day_utc),
        ).fetchone()
        return int(row["cnt"]) if row else 0

    def authenticate_and_check_quota(
        self,
        *,
        api_key: Optional[str] = None,
        rapidapi_proxy_secret: Optional[str] = None,
        rapidapi_user: Optional[str] = None,
        rapidapi_subscription: Optional[str] = None,
        consume_quota: bool = True,
        now_utc: Optional[dt.datetime] = None,
    ) -> AuthContext:
        """Authenticate via RapidAPI proxy header or API key, then enforce UTC daily limit."""
        day_utc, reset_unix = _utc_day_and_reset(now_utc)

        # Path A: RapidAPI Proxy Secret authentication
        if rapidapi_proxy_secret is not None:
            expected = self.settings.rapidapi_proxy_secret
            if not expected or not hmac.compare_digest(rapidapi_proxy_secret, expected):
                raise AuthError("Invalid X-RapidAPI-Proxy-Secret header.")

            sub_raw = (rapidapi_subscription or "BASIC").strip().upper()
            plan_name = RAPIDAPI_SUBSCRIPTION_MAP.get(sub_raw, "free")
            plan_cfg = self.settings.get_plan(plan_name)
            user_slug = (rapidapi_user or "anonymous").strip() or "anonymous"
            principal_id = f"rapidapi:{user_slug}"

            with self._lock, self._connect() as conn:
                used = self._count_used_today(conn, principal_id, day_utc)
                if consume_quota and used >= plan_cfg.daily_limit:
                    raise RateLimitError(
                        f"Daily quota exceeded for plan '{plan_cfg.name}' ({used}/{plan_cfg.daily_limit}).",
                        limit=plan_cfg.daily_limit,
                        used=used,
                        reset_unix=reset_unix,
                    )
                projected_used = used + (1 if consume_quota else 0)
                return AuthContext(
                    principal_id=principal_id,
                    auth_source="rapidapi",
                    plan=plan_cfg.name,
                    daily_limit=plan_cfg.daily_limit,
                    price_per_call_usd=plan_cfg.price_per_call_usd,
                    used_today=projected_used,
                    remaining_today=max(0, plan_cfg.daily_limit - projected_used),
                    reset_unix=reset_unix,
                )

        # Path B: Direct API Key authentication (X-API-Key or Bearer token)
        if not api_key or not api_key.strip():
            raise AuthError("Missing credentials. Supply 'X-API-Key', 'Authorization: Bearer <key>', or RapidAPI proxy headers.")

        key_hash = _hash_key(api_key.strip())
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT key_prefix, plan, daily_limit, price_per_1k_usd, is_active
                FROM api_keys
                WHERE key_hash = ?
                """,
                (key_hash,),
            ).fetchone()
            if row is None:
                raise AuthError("Invalid API key.")
            if int(row["is_active"]) != 1:
                raise AuthError("API key has been revoked.")

            principal_id = f"key:{row['key_prefix']}"
            daily_limit = int(row["daily_limit"])
            price_per_call = float(row["price_per_1k_usd"]) / 1000.0
            used = self._count_used_today(conn, principal_id, day_utc)

            if consume_quota and used >= daily_limit:
                raise RateLimitError(
                    f"Daily quota exceeded for plan '{row['plan']}' ({used}/{daily_limit}). Upgrade plan or retry after UTC midnight.",
                    limit=daily_limit,
                    used=used,
                    reset_unix=reset_unix,
                )

            projected_used = used + (1 if consume_quota else 0)
            return AuthContext(
                principal_id=principal_id,
                auth_source="api_key",
                plan=str(row["plan"]),
                daily_limit=daily_limit,
                price_per_call_usd=price_per_call,
                used_today=projected_used,
                remaining_today=max(0, daily_limit - projected_used),
                reset_unix=reset_unix,
            )

    def record_usage(
        self,
        ctx: AuthContext,
        *,
        endpoint: str,
        protocol: str,
        status_code: int,
        billable: bool = True,
        input_bytes: int = 0,
        output_bytes: int = 0,
        duration_ms: float = 0.0,
        now_utc: Optional[dt.datetime] = None,
    ) -> None:
        now = now_utc or dt.datetime.now(dt.timezone.utc)
        day_utc = now.strftime("%Y-%m-%d")
        est_rev = ctx.price_per_call_usd if (billable and status_code < 400) else 0.0

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO usage_logs (
                    timestamp_utc, day_utc, principal_id, auth_source, plan,
                    endpoint, protocol, status_code, billable,
                    input_bytes, output_bytes, duration_ms, estimated_revenue_usd
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now.isoformat(),
                    day_utc,
                    ctx.principal_id,
                    ctx.auth_source,
                    ctx.plan,
                    endpoint,
                    protocol,
                    int(status_code),
                    1 if billable else 0,
                    int(input_bytes),
                    int(output_bytes),
                    round(float(duration_ms), 3),
                    round(float(est_rev), 6),
                ),
            )

    def get_principal_usage(self, ctx: AuthContext, now_utc: Optional[dt.datetime] = None) -> Dict[str, Any]:
        day_utc, _ = _utc_day_and_reset(now_utc)
        with self._lock, self._connect() as conn:
            used_today = self._count_used_today(conn, ctx.principal_id, day_utc)
            agg = conn.execute(
                """
                SELECT COUNT(*) AS total_requests, COALESCE(SUM(estimated_revenue_usd), 0.0) AS est_rev
                FROM usage_logs
                WHERE principal_id = ? AND billable = 1
                """,
                (ctx.principal_id,),
            ).fetchone()
        return {
            "principal_id": ctx.principal_id,
            "auth_source": ctx.auth_source,
            "plan": ctx.plan,
            "day_utc": day_utc,
            "used_today": used_today,
            "daily_limit": ctx.daily_limit,
            "remaining_today": max(0, ctx.daily_limit - used_today),
            "total_requests": int(agg["total_requests"]) if agg else 0,
            "estimated_revenue_usd": round(float(agg["est_rev"]), 6) if agg else 0.0,
        }

    def get_admin_revenue_summary(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            totals = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    COALESCE(SUM(CASE WHEN billable = 1 THEN 1 ELSE 0 END), 0) AS billable_requests,
                    COALESCE(SUM(estimated_revenue_usd), 0.0) AS estimated_revenue_usd,
                    COALESCE(AVG(duration_ms), 0.0) AS avg_duration_ms
                FROM usage_logs
                """
            ).fetchone()
            by_plan_rows = conn.execute(
                """
                SELECT plan, auth_source, protocol,
                       COUNT(*) AS requests,
                       COALESCE(SUM(estimated_revenue_usd), 0.0) AS revenue_usd
                FROM usage_logs
                WHERE billable = 1
                GROUP BY plan, auth_source, protocol
                ORDER BY revenue_usd DESC, requests DESC
                """
            ).fetchall()
            keys_count = conn.execute("SELECT COUNT(*) AS c FROM api_keys WHERE is_active = 1").fetchone()

        return {
            "active_api_keys": int(keys_count["c"]) if keys_count else 0,
            "total_events": int(totals["total_events"]) if totals else 0,
            "billable_requests": int(totals["billable_requests"]) if totals else 0,
            "estimated_revenue_usd": round(float(totals["estimated_revenue_usd"]), 6) if totals else 0.0,
            "avg_duration_ms": round(float(totals["avg_duration_ms"]), 2) if totals else 0.0,
            "marginal_llm_cost_usd": 0.0,
            "breakdown": [
                {
                    "plan": r["plan"],
                    "auth_source": r["auth_source"],
                    "protocol": r["protocol"],
                    "requests": int(r["requests"]),
                    "revenue_usd": round(float(r["revenue_usd"]), 6),
                }
                for r in by_plan_rows
            ],
        }
