"""Environment-driven configuration and plan pricing for Micro-API Stage 3."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict


@dataclass(frozen=True)
class PlanConfig:
    name: str
    daily_limit: int
    price_per_1k_usd: float
    monthly_fee_usd: float

    @property
    def price_per_call_usd(self) -> float:
        return self.price_per_1k_usd / 1000.0


DEFAULT_PLANS: Dict[str, PlanConfig] = {
    "free": PlanConfig(name="free", daily_limit=50, price_per_1k_usd=0.0, monthly_fee_usd=0.0),
    "pro": PlanConfig(name="pro", daily_limit=2_000, price_per_1k_usd=2.0, monthly_fee_usd=9.99),
    "enterprise": PlanConfig(name="enterprise", daily_limit=50_000, price_per_1k_usd=1.5, monthly_fee_usd=49.0),
}

# Mapping RapidAPI X-RapidAPI-Subscription header values -> internal plan tier
RAPIDAPI_SUBSCRIPTION_MAP: Dict[str, str] = {
    "FREE": "free",
    "BASIC": "free",
    "PRO": "pro",
    "ULTRA": "enterprise",
    "MEGA": "enterprise",
    "CUSTOM": "enterprise",
}


@dataclass
class Settings:
    app_name: str = "CleanParse A2A Micro-API"
    app_version: str = "1.0.0"
    db_path: Path = field(
        default_factory=lambda: Path(
            os.environ.get(
                "MICRO_API_DB_PATH",
                str(Path(__file__).resolve().parents[1] / "data" / "metering.db"),
            )
        )
    )
    rapidapi_proxy_secret: str = field(
        default_factory=lambda: os.environ.get("RAPIDAPI_PROXY_SECRET", "")
    )
    admin_secret: str = field(
        default_factory=lambda: os.environ.get("ADMIN_SECRET", "dev-admin-secret-change-me")
    )
    allow_self_serve_free_keys: bool = field(
        default_factory=lambda: os.environ.get("ALLOW_SELF_SERVE_FREE_KEYS", "true").lower() == "true"
    )
    free_daily_limit: int = field(
        default_factory=lambda: int(os.environ.get("FREE_DAILY_LIMIT", "50"))
    )
    max_input_bytes: int = field(
        default_factory=lambda: int(os.environ.get("MAX_INPUT_BYTES", str(2 * 1024 * 1024)))
    )
    fetch_timeout_sec: float = field(
        default_factory=lambda: float(os.environ.get("FETCH_TIMEOUT_SEC", "10.0"))
    )
    user_agent: str = "CleanParse-A2A-Bot/1.0 (+https://cleanparse.example)"

    def get_plan(self, plan_name: str) -> PlanConfig:
        key = (plan_name or "free").strip().lower()
        base = DEFAULT_PLANS.get(key, DEFAULT_PLANS["free"])
        if key == "free" and self.free_daily_limit != base.daily_limit:
            return PlanConfig(
                name="free",
                daily_limit=self.free_daily_limit,
                price_per_1k_usd=base.price_per_1k_usd,
                monthly_fee_usd=base.monthly_fee_usd,
            )
        return base
