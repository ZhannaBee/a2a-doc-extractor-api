"""Pydantic v2 request and response schemas for REST & OpenAPI/RapidAPI specs."""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class ExtractRequest(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "examples": [
                {
                    "html": "<html><head><title>Q4 Report</title></head><body><main><h1>Q4 Earnings</h1><table><tr><th>Metric</th><th>Value</th></tr><tr><td>Revenue</td><td>$12.4M</td></tr></table></main></body></html>",
                    "include_links": True,
                    "include_tables": True,
                    "max_markdown_chars": 50000,
                }
            ]
        }
    )

    url: Optional[str] = Field(
        default=None,
        description="Public HTTP(S) URL to fetch and parse (SSRF-protected).",
    )
    html: Optional[str] = Field(
        default=None,
        description="Raw HTML document string to parse locally with zero LLM cost.",
    )
    text: Optional[str] = Field(
        default=None,
        description="Raw plain text or markdown-like text to normalize into structured JSON & Markdown.",
    )
    include_tables: bool = Field(default=True, description="Extract normalized 2D tables as JSON and Markdown.")
    include_links: bool = Field(default=True, description="Extract deduplicated hyperlinks with anchor text.")
    max_markdown_chars: int = Field(
        default=100_000,
        ge=100,
        le=500_000,
        description="Maximum character budget for returned LLM Markdown.",
    )

    @model_validator(mode="after")
    def validate_exactly_one_source(self) -> "ExtractRequest":
        provided = [
            name
            for name, val in (("url", self.url), ("html", self.html), ("text", self.text))
            if val is not None and str(val).strip() != ""
        ]
        if len(provided) == 0:
            raise ValueError("Provide one of 'url', 'html', or 'text'.")
        if len(provided) > 1:
            raise ValueError(f"Provide only one input source; received: {', '.join(provided)}.")
        return self


class TableExtractRequest(BaseModel):
    url: Optional[str] = Field(default=None, description="Public HTTP(S) URL to fetch.")
    html: Optional[str] = Field(default=None, description="Raw HTML string containing tables.")

    @model_validator(mode="after")
    def validate_source(self) -> "TableExtractRequest":
        has_url = bool(self.url and self.url.strip())
        has_html = bool(self.html and self.html.strip())
        if has_url == has_html:
            raise ValueError("Provide exactly one of 'url' or 'html'.")
        return self


class ExtractedMetadata(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    author: Optional[str] = None
    published_date: Optional[str] = None
    canonical_url: Optional[str] = None
    language: Optional[str] = None
    site_name: Optional[str] = None
    open_graph: Dict[str, str] = Field(default_factory=dict)
    json_ld_types: List[str] = Field(default_factory=list)


class ExtractedTable(BaseModel):
    index: int
    caption: Optional[str] = None
    headers: List[str]
    rows: List[List[str]]
    records: List[Dict[str, str]]
    row_count: int
    col_count: int
    markdown: str


class ExtractedLink(BaseModel):
    text: str
    href: str


class ContentStats(BaseModel):
    raw_input_chars: int
    clean_text_chars: int
    markdown_chars: int
    word_count: int
    estimated_raw_tokens: int
    estimated_markdown_tokens: int
    token_reduction_pct: float
    table_count: int
    link_count: int
    heading_count: int


class DocumentPayload(BaseModel):
    source_type: Literal["url", "html", "text"]
    source_url: Optional[str] = None
    metadata: ExtractedMetadata
    headings: List[Dict[str, Any]]
    content_text: str
    markdown: str
    tables: List[ExtractedTable]
    links: List[ExtractedLink]
    stats: ContentStats
    validation_warnings: List[str] = Field(default_factory=list)


class ExtractResponse(BaseModel):
    ok: bool = True
    document: DocumentPayload
    metering: Dict[str, Any]


class TableExtractResponse(BaseModel):
    ok: bool = True
    source_type: Literal["url", "html"]
    source_url: Optional[str] = None
    table_count: int
    tables: List[ExtractedTable]
    metering: Dict[str, Any]


class IssueKeyRequest(BaseModel):
    label: str = Field(..., min_length=1, max_length=100, description="Owner or agent label.")
    plan: Literal["free", "pro", "enterprise"] = Field(default="free")


class IssueKeyResponse(BaseModel):
    ok: bool = True
    api_key: str
    key_prefix: str
    label: str
    plan: str
    daily_limit: int
    price_per_1k_usd: float


class UsageResponse(BaseModel):
    ok: bool = True
    principal_id: str
    auth_source: str
    plan: str
    day_utc: str
    used_today: int
    daily_limit: int
    remaining_today: int
    total_requests: int
    estimated_revenue_usd: float
