"""Unit tests for the zero-LLM HTML/Text/Table extractor and SSRF guard."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.extractor import (
    UnsafeURLError,
    parse_html_document,
    parse_plain_text_document,
    validate_public_url,
)


COMPLEX_HTML = """<!DOCTYPE html>
<html lang="ko">
<head>
  <meta charset="utf-8" />
  <title>2026 분기 실적 보고서</title>
  <meta name="description" content="에이전트용 무손실 데이터 추출 테스트 문서" />
  <meta property="og:site_name" content="CleanParse Bench" />
  <link rel="canonical" href="/reports/2026-q4" />
  <script type="application/ld+json">
    {"@type": "Article", "author": {"name": "Kim Dev"}, "datePublished": "2026-11-26"}
  </script>
  <style>.hidden { display: none; } body { color: #111; }</style>
</head>
<body>
  <nav><a href="/home">Home</a><a href="/pricing">Pricing</a></nav>
  <div class="cookie-banner">Accept all cookies now!</div>
  <script>console.log("SHOULD_NOT_LEAK");</script>
  <main>
    <h1>2026 Q4 핵심 실적</h1>
    <p>순수 로컬 파싱으로 <strong>비용 $0</strong> 달성과 <a href="/docs/api">API 문서</a> 링크 확인.</p>
    <div style="display: none">HIDDEN_TEXT_MUST_NOT_APPEAR</div>
    <h2>재무 요약표</h2>
    <table>
      <caption>부문별 매출</caption>
      <thead>
        <tr>
          <th rowspan="2">부문</th>
          <th colspan="2">매출 (억원)</th>
        </tr>
        <tr>
          <th>Q3</th>
          <th>Q4 | 잠정</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td rowspan="2">클라우드</td>
          <td>120</td>
          <td>155</td>
        </tr>
        <tr>
          <td>30</td>
          <td>45</td>
        </tr>
        <tr>
          <td>AI API</td>
          <td>80</td>
          <td>140</td>
        </tr>
      </tbody>
    </table>
    <pre><code class="language-python">print("hello a2a")</code></pre>
  </main>
  <footer>Copyright 2026 Noise Footer</footer>
</body>
</html>
"""


def test_complex_html_extraction_metadata_boilerplate_and_tables() -> None:
    doc = parse_html_document(
        COMPLEX_HTML,
        source_type="url",
        source_url="https://example.com/reports/2026-q4",
    )

    # Metadata accuracy
    assert doc.metadata.title == "2026 분기 실적 보고서"
    assert doc.metadata.description == "에이전트용 무손실 데이터 추출 테스트 문서"
    assert doc.metadata.author == "Kim Dev"
    assert doc.metadata.published_date == "2026-11-26"
    assert doc.metadata.language == "ko"
    assert doc.metadata.site_name == "CleanParse Bench"
    assert doc.metadata.canonical_url == "https://example.com/reports/2026-q4"
    assert "Article" in doc.metadata.json_ld_types

    # Boilerplate & hidden text completely stripped
    assert "SHOULD_NOT_LEAK" not in doc.markdown
    assert "HIDDEN_TEXT_MUST_NOT_APPEAR" not in doc.markdown
    assert "Accept all cookies" not in doc.markdown
    assert "Noise Footer" not in doc.markdown

    # Main content, absolute links, code fence preserved
    assert "2026 Q4 핵심 실적" in doc.markdown
    assert "[API 문서](https://example.com/docs/api)" in doc.markdown
    assert "```python\nprint(\"hello a2a\")\n```" in doc.markdown
    assert any(l.href == "https://example.com/docs/api" for l in doc.links)

    # Lossless colspan/rowspan table normalization + pipe escaping
    assert len(doc.tables) == 1
    tbl = doc.tables[0]
    assert tbl.caption == "부문별 매출"
    assert tbl.col_count == 3
    assert tbl.row_count == 3
    assert tbl.headers == ["부문", "매출 (억원) / Q3", "매출 (억원) / Q4 | 잠정"]
    # Rowspan on "클라우드" expanded into row 1 as well
    assert tbl.rows[0] == ["클라우드", "120", "155"]
    assert tbl.rows[1] == ["클라우드", "30", "45"]
    assert tbl.rows[2] == ["AI API", "80", "140"]
    assert tbl.records[1]["부문"] == "클라우드"
    assert r"Q4 \| 잠정" in tbl.markdown

    # Token reduction metric computed
    assert doc.stats.estimated_raw_tokens > doc.stats.estimated_markdown_tokens
    assert doc.stats.token_reduction_pct > 20.0


def test_malformed_html_and_truncation_edge_cases() -> None:
    broken = "<html><body><h1>Unclosed Heading<p>Paragraph 1<table><tr><td>A<td>B<tr><td>1<td>2"
    doc = parse_html_document(broken, max_markdown_chars=120)
    assert "Unclosed Heading" in doc.markdown
    assert len(doc.tables) == 1
    assert doc.tables[0].headers == ["A", "B"]
    assert doc.tables[0].rows == [["1", "2"]]

    long_html = "<html><body><main>" + ("word " * 500) + "</main></body></html>"
    trunc = parse_html_document(long_html, max_markdown_chars=150)
    assert trunc.markdown.endswith("...[truncated]")
    assert any("truncated" in w.lower() for w in trunc.validation_warnings)


def test_plain_text_normalization() -> None:
    raw = "# Release Notes\r\n\r\n\r\n\r\n- Fast local extraction\r\n- Zero LLM spend\r\n"
    doc = parse_plain_text_document(raw)
    assert doc.source_type == "text"
    assert doc.metadata.title == "Release Notes"
    assert len(doc.headings) == 1
    assert "\r" not in doc.markdown
    assert "\n\n\n" not in doc.markdown


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://127.0.0.1/admin",
        "http://localhost:8000/health",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.1/router",
        "http://[::1]/secret",
        "file:///etc/passwd",
        "ftp://example.com/file.txt",
        "javascript:alert(1)",
    ],
)
def test_ssrf_guard_blocks_unsafe_urls(bad_url: str) -> None:
    with pytest.raises(UnsafeURLError):
        validate_public_url(bad_url)
