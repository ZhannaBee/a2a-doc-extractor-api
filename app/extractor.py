"""Zero-LLM local HTML/URL/Text -> Normalized JSON & LLM Markdown extraction engine.

Features:
  - SSRF-safe async HTTP(S) URL fetching (blocks loopback, RFC1918, link-local, metadata IPs, non-http schemes)
  - Boilerplate stripping (script, style, nav, footer, aside, ads, hidden elements) + main-content targeting
  - Rich metadata extraction (title, meta tags, OpenGraph, Twitter cards, JSON-LD types, canonical URL, language)
  - Lossless HTML Table normalization with full colspan/rowspan grid expansion, header inference, JSON records, and GFM Markdown
  - Deterministic HTML -> clean LLM Markdown conversion (headings, lists, code blocks, blockquotes, links, tables)
  - Token-reduction statistics (raw HTML vs clean LLM Markdown)
"""

from __future__ import annotations

import ipaddress
import json
import math
import re
import socket
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup, NavigableString, Tag

from app.schemas import (
    ContentStats,
    DocumentPayload,
    ExtractedLink,
    ExtractedMetadata,
    ExtractedTable,
)

BOILERPLATE_TAGS = {
    "script",
    "style",
    "noscript",
    "iframe",
    "svg",
    "canvas",
    "template",
    "object",
    "embed",
    "button",
    "input",
    "select",
    "textarea",
    "form",
}
CHROME_TAGS = {"nav", "header", "footer", "aside"}
NOISE_CLASS_RE = re.compile(
    r"(?:^|[\s_-])(cookie|banner|popup|modal|advert|adsense|promo|sidebar|breadcrumb|share-buttons|newsletter)(?:$|[\s_-])",
    re.IGNORECASE,
)
WHITESPACE_RE = re.compile(r"[ \t\r\f\v]+")
MULTI_NEWLINE_RE = re.compile(r"\n{3,}")


class UnsafeURLError(ValueError):
    """Raised when a URL fails SSRF or scheme safety validation."""


class FetchError(RuntimeError):
    """Raised when fetching an upstream public URL fails."""


def _is_forbidden_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_public_url(url: str) -> str:
    """Validate URL scheme and reject private/loopback/metadata IP targets (SSRF guard)."""
    cleaned = (url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise UnsafeURLError(f"Unsupported URL scheme '{parsed.scheme or 'none'}'. Only http/https allowed.")
    host = parsed.hostname
    if not host:
        raise UnsafeURLError("URL must include a valid hostname.")

    low_host = host.lower()
    if low_host in ("localhost", "localhost.localdomain", "metadata.google.internal") or low_host.endswith(".local"):
        raise UnsafeURLError(f"Blocked internal hostname: {host}")

    # Direct IP literal check
    try:
        ip_literal = ipaddress.ip_address(low_host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        if _is_forbidden_ip(ip_literal):
            raise UnsafeURLError(f"Blocked non-public IP address: {host}")
        return cleaned

    # DNS resolution check to prevent DNS-rebinding/private-IP resolution
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise FetchError(f"DNS lookup failed for host '{host}': {exc}") from exc

    if not infos:
        raise FetchError(f"No DNS records resolved for host '{host}'.")

    for _, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if _is_forbidden_ip(ip_obj):
            raise UnsafeURLError(f"Host '{host}' resolved to non-public IP '{ip_str}'.")

    return cleaned


async def fetch_url_content(
    url: str,
    *,
    timeout_sec: float = 10.0,
    max_bytes: int = 2 * 1024 * 1024,
    user_agent: str = "CleanParse-A2A-Bot/1.0",
) -> Tuple[str, str, str]:
    """Fetch a validated public URL safely and return (final_url, content_type, body_text)."""
    safe_url = validate_public_url(url)
    headers = {"User-Agent": user_agent, "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5"}

    try:
        async with httpx.AsyncClient(
            timeout=timeout_sec,
            follow_redirects=True,
            max_redirects=5,
            headers=headers,
        ) as client:
            async with client.stream("GET", safe_url) as resp:
                # Re-validate final redirect destination for SSRF safety
                final_url = str(resp.url)
                if final_url != safe_url:
                    validate_public_url(final_url)

                if resp.status_code >= 400:
                    raise FetchError(f"Upstream URL returned HTTP {resp.status_code}.")

                chunks: List[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise FetchError(f"Upstream response exceeded max limit of {max_bytes} bytes.")
                    chunks.append(chunk)

                raw_bytes = b"".join(chunks)
                encoding = resp.encoding or "utf-8"
                body_text = raw_bytes.decode(encoding, errors="replace")
                content_type = resp.headers.get("content-type", "text/html").lower()
                return final_url, content_type, body_text
    except (UnsafeURLError, FetchError):
        raise
    except httpx.TimeoutException as exc:
        raise FetchError(f"Timed out fetching URL after {timeout_sec}s.") from exc
    except httpx.HTTPError as exc:
        raise FetchError(f"HTTP error fetching URL: {exc}") from exc


def _clean_inline(text: str) -> str:
    return WHITESPACE_RE.sub(" ", text).strip()


def _escape_md_cell(text: str) -> str:
    cleaned = _clean_inline(text.replace("\n", " "))
    return cleaned.replace("|", r"\|")


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    # Practical heuristic: ~4 chars per token for Latin, ~1.5 chars per token for CJK
    cjk_chars = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff" or "\uac00" <= ch <= "\ud7af" or "\u3040" <= ch <= "\u30ff")
    other_chars = len(text) - cjk_chars
    return max(1, int(math.ceil(other_chars / 4.0 + cjk_chars / 1.5)))


def _extract_metadata(soup: BeautifulSoup, source_url: Optional[str] = None) -> ExtractedMetadata:
    og: Dict[str, str] = {}
    meta_map: Dict[str, str] = {}

    for m in soup.find_all("meta"):
        content = (m.get("content") or "").strip()
        if not content:
            continue
        prop = (m.get("property") or "").strip().lower()
        name = (m.get("name") or "").strip().lower()
        if prop.startswith("og:"):
            og[prop[3:]] = content
        if prop:
            meta_map[prop] = content
        if name:
            meta_map[name] = content

    title = None
    if og.get("title"):
        title = og["title"]
    elif soup.title and soup.title.string:
        title = _clean_inline(soup.title.string)
    else:
        h1 = soup.find("h1")
        if h1:
            title = _clean_inline(h1.get_text(" ", strip=True))

    canonical_url = None
    link_canon = soup.find("link", attrs={"rel": lambda r: r and "canonical" in (r if isinstance(r, list) else [r])})
    if link_canon and link_canon.get("href"):
        href = str(link_canon["href"]).strip()
        canonical_url = urljoin(source_url, href) if source_url else href
    elif og.get("url"):
        canonical_url = og["url"]

    html_tag = soup.find("html")
    language = None
    if html_tag and html_tag.get("lang"):
        language = str(html_tag["lang"]).strip()

    json_ld_types: List[str] = []
    author = meta_map.get("author") or meta_map.get("article:author")
    published = (
        meta_map.get("article:published_time")
        or meta_map.get("pubdate")
        or meta_map.get("date")
        or meta_map.get("dc.date.issued")
    )

    for script in soup.find_all("script", attrs={"type": "application/ld+json"}):
        raw_ld = script.string or script.get_text() or ""
        try:
            parsed = json.loads(raw_ld)
        except (json.JSONDecodeError, TypeError):
            continue
        nodes = parsed if isinstance(parsed, list) else [parsed]
        for node in nodes:
            if not isinstance(node, dict):
                continue
            ld_type = node.get("@type")
            if isinstance(ld_type, str) and ld_type not in json_ld_types:
                json_ld_types.append(ld_type)
            elif isinstance(ld_type, list):
                for t in ld_type:
                    if isinstance(t, str) and t not in json_ld_types:
                        json_ld_types.append(t)
            if not published and isinstance(node.get("datePublished"), str):
                published = node["datePublished"]
            if not author:
                auth = node.get("author")
                if isinstance(auth, str):
                    author = auth
                elif isinstance(auth, dict) and isinstance(auth.get("name"), str):
                    author = auth["name"]

    if not published:
        time_tag = soup.find("time")
        if time_tag:
            published = (time_tag.get("datetime") or time_tag.get_text(strip=True) or "").strip() or None

    description = og.get("description") or meta_map.get("description") or meta_map.get("twitter:description")
    site_name = og.get("site_name") or meta_map.get("application-name")

    return ExtractedMetadata(
        title=title or None,
        description=description or None,
        author=author or None,
        published_date=published or None,
        canonical_url=canonical_url or None,
        language=language or None,
        site_name=site_name or None,
        open_graph=og,
        json_ld_types=json_ld_types,
    )


def _table_to_markdown(headers: List[str], rows: List[List[str]]) -> str:
    if not headers and not rows:
        return ""
    col_count = max(len(headers), max((len(r) for r in rows), default=0))
    if col_count == 0:
        return ""

    norm_headers = [
        _escape_md_cell(headers[i]) if i < len(headers) and headers[i].strip() else f"col_{i + 1}"
        for i in range(col_count)
    ]
    lines = [
        "| " + " | ".join(norm_headers) + " |",
        "| " + " | ".join(["---"] * col_count) + " |",
    ]
    for row in rows:
        padded = [_escape_md_cell(row[i]) if i < len(row) else "" for i in range(col_count)]
        lines.append("| " + " | ".join(padded) + " |")
    return "\n".join(lines)


def normalize_html_table(table_tag: Tag, index: int) -> Optional[ExtractedTable]:
    """Expand colspan/rowspan cells into a lossless rectangular 2D grid, JSON records, and GFM Markdown."""
    caption_tag = table_tag.find("caption", recursive=False)
    caption = _clean_inline(caption_tag.get_text(" ", strip=True)) if caption_tag else None

    # Collect direct rows of this table (ignoring rows inside nested sub-tables)
    tr_tags: List[Tag] = []
    for child in table_tag.find_all(["thead", "tbody", "tfoot", "tr"], recursive=False):
        if child.name == "tr":
            tr_tags.append(child)
        else:
            tr_tags.extend(child.find_all("tr", recursive=False))

    if not tr_tags:
        return None

    grid: List[List[Optional[str]]] = []
    header_row_flags: List[bool] = []

    for r_idx, tr in enumerate(tr_tags):
        cells = tr.find_all(["th", "td"], recursive=False)
        if not cells:
            continue
        while len(grid) <= r_idx:
            grid.append([])

        in_thead = tr.parent is not None and tr.parent.name == "thead"
        all_th = all(c.name == "th" for c in cells)
        header_row_flags.append(in_thead or (r_idx == 0 and all_th))

        c_cursor = 0
        for cell in cells:
            while c_cursor < len(grid[r_idx]) and grid[r_idx][c_cursor] is not None:
                c_cursor += 1

            raw_text = _clean_inline(cell.get_text(" ", strip=True))
            try:
                colspan = max(1, min(int(cell.get("colspan", 1)), 50))
            except (TypeError, ValueError):
                colspan = 1
            try:
                rowspan = max(1, min(int(cell.get("rowspan", 1)), 200))
            except (TypeError, ValueError):
                rowspan = 1

            for dr in range(rowspan):
                target_r = r_idx + dr
                while len(grid) <= target_r:
                    grid.append([])
                needed_len = c_cursor + colspan
                if len(grid[target_r]) < needed_len:
                    grid[target_r].extend([None] * (needed_len - len(grid[target_r])))
                for dc in range(colspan):
                    if grid[target_r][c_cursor + dc] is None:
                        grid[target_r][c_cursor + dc] = raw_text

            c_cursor += colspan

    # Filter out completely empty rows and rectangularize width
    clean_rows: List[List[str]] = []
    clean_flags: List[bool] = []
    max_cols = max((len(r) for r in grid), default=0)
    if max_cols == 0:
        return None

    for i, row in enumerate(grid):
        vals = [(row[j] if j < len(row) and row[j] is not None else "") for j in range(max_cols)]
        if any(v != "" for v in vals):
            clean_rows.append(vals)
            clean_flags.append(header_row_flags[i] if i < len(header_row_flags) else False)

    if not clean_rows:
        return None

    # Determine headers: merge multi-row thead headers if present, else infer first row if >=2 rows
    header_rows: List[List[str]] = []
    data_start = 0
    for i, is_hdr in enumerate(clean_flags):
        if is_hdr:
            header_rows.append(clean_rows[i])
            data_start = i + 1
        else:
            break

    if header_rows:
        headers: List[str] = []
        for col_i in range(max_cols):
            parts: List[str] = []
            for hrow in header_rows:
                val = hrow[col_i].strip()
                if val and (not parts or parts[-1] != val):
                    parts.append(val)
            headers.append(" / ".join(parts) if parts else f"col_{col_i + 1}")
        body_rows = clean_rows[data_start:]
    elif len(clean_rows) >= 2:
        headers = [v if v else f"col_{i + 1}" for i, v in enumerate(clean_rows[0])]
        body_rows = clean_rows[1:]
    else:
        headers = [f"col_{i + 1}" for i in range(max_cols)]
        body_rows = clean_rows

    # Deduplicate duplicate header names cleanly for JSON records
    unique_headers: List[str] = []
    seen_counts: Dict[str, int] = {}
    for h in headers:
        cnt = seen_counts.get(h, 0) + 1
        seen_counts[h] = cnt
        unique_headers.append(h if cnt == 1 else f"{h}_{cnt}")

    records = [
        {unique_headers[i]: row[i] for i in range(max_cols)}
        for row in body_rows
    ]
    md = _table_to_markdown(unique_headers, body_rows)

    return ExtractedTable(
        index=index,
        caption=caption,
        headers=unique_headers,
        rows=body_rows,
        records=records,
        row_count=len(body_rows),
        col_count=max_cols,
        markdown=md,
    )


def _select_main_container(soup: BeautifulSoup) -> Tag:
    """Heuristically pick <main> / <article> or highest-density content container."""
    for selector in ("main", "article", '[role="main"]'):
        found = soup.select_one(selector)
        if found and len(found.get_text(" ", strip=True)) >= 40:
            return found

    body = soup.body or soup
    best_node = body
    best_score = 0.0
    for tag in body.find_all(["div", "section"], limit=80):
        # Skip obvious noise wrappers
        cls_id = " ".join(tag.get("class") or []) + " " + str(tag.get("id") or "")
        if NOISE_CLASS_RE.search(cls_id):
            continue
        p_text = sum(len(p.get_text(" ", strip=True)) for p in tag.find_all(["p", "li", "td", "pre"], recursive=True))
        if p_text > best_score and p_text >= 200:
            best_score = float(p_text)
            best_node = tag
    return best_node


def _strip_noise(root: Tag) -> None:
    """Remove non-content tags and obvious banner/ad blocks in-place."""
    for tag in list(root.find_all(list(BOILERPLATE_TAGS))):
        tag.decompose()

    # Remove nav/header/footer/aside unless they ARE the root container
    for tag in list(root.find_all(list(CHROME_TAGS))):
        if tag is not root:
            tag.decompose()

    for tag in list(root.find_all(True)):
        if tag is root or tag.attrs is None:
            continue
        style = str(tag.get("style") or "").replace(" ", "").lower()
        if "display:none" in style or "visibility:hidden" in style or tag.has_attr("hidden"):
            tag.decompose()
            continue
        cls_id = " ".join(tag.get("class") or []) + " " + str(tag.get("id") or "")
        if cls_id.strip() and NOISE_CLASS_RE.search(cls_id):
            # Only drop if not holding substantial table/article content
            if len(tag.get_text(" ", strip=True)) < 500 and not tag.find("table"):
                tag.decompose()


def _node_to_markdown(
    node: Tag | NavigableString,
    *,
    source_url: Optional[str],
    table_md_by_id: Dict[int, str],
    list_depth: int = 0,
) -> str:
    if isinstance(node, NavigableString):
        text = str(node)
        return WHITESPACE_RE.sub(" ", text)

    name = (node.name or "").lower()
    if name in BOILERPLATE_TAGS:
        return ""

    if name == "table":
        md = table_md_by_id.get(id(node), "")
        return f"\n\n{md}\n\n" if md else ""

    if name in ("h1", "h2", "h3", "h4", "h5", "h6"):
        level = int(name[1])
        txt = _clean_inline(node.get_text(" ", strip=True))
        return f"\n\n{'#' * level} {txt}\n\n" if txt else ""

    if name == "br":
        return "\n"

    if name == "hr":
        return "\n\n---\n\n"

    if name == "pre":
        code_tag = node.find("code")
        lang = ""
        if code_tag and code_tag.get("class"):
            for cls in code_tag.get("class"):
                if str(cls).startswith("language-"):
                    lang = str(cls)[len("language-") :]
                    break
        code_text = (code_tag.get_text() if code_tag else node.get_text()).strip("\n")
        return f"\n\n```{lang}\n{code_text}\n```\n\n" if code_text else ""

    if name == "code":
        txt = node.get_text()
        return f"`{txt}`" if txt else ""

    if name in ("strong", "b"):
        inner = _clean_inline("".join(_node_to_markdown(c, source_url=source_url, table_md_by_id=table_md_by_id, list_depth=list_depth) for c in node.children))
        return f"**{inner}**" if inner else ""

    if name in ("em", "i"):
        inner = _clean_inline("".join(_node_to_markdown(c, source_url=source_url, table_md_by_id=table_md_by_id, list_depth=list_depth) for c in node.children))
        return f"*{inner}*" if inner else ""

    if name == "a":
        label = _clean_inline(node.get_text(" ", strip=True))
        href = (node.get("href") or "").strip()
        if href and not href.lower().startswith(("javascript:", "mailto:", "#")):
            abs_href = urljoin(source_url, href) if source_url else href
            return f"[{label or abs_href}]({abs_href})"
        return label

    if name == "blockquote":
        inner = "".join(_node_to_markdown(c, source_url=source_url, table_md_by_id=table_md_by_id, list_depth=list_depth) for c in node.children).strip()
        if not inner:
            return ""
        quoted = "\n".join(f"> {line}" if line.strip() else ">" for line in inner.splitlines())
        return f"\n\n{quoted}\n\n"

    if name in ("ul", "ol"):
        items: List[str] = []
        indent = "  " * list_depth
        idx = 1
        for child in node.find_all("li", recursive=False):
            inner = "".join(
                _node_to_markdown(c, source_url=source_url, table_md_by_id=table_md_by_id, list_depth=list_depth + 1)
                for c in child.children
            ).strip()
            if inner:
                prefix = f"{idx}. " if name == "ol" else "- "
                items.append(f"{indent}{prefix}{inner}")
                idx += 1
        return ("\n\n" + "\n".join(items) + "\n\n") if items else ""

    if name == "p":
        inner = "".join(_node_to_markdown(c, source_url=source_url, table_md_by_id=table_md_by_id, list_depth=list_depth) for c in node.children).strip()
        return f"\n\n{inner}\n\n" if inner else ""

    inner = "".join(
        _node_to_markdown(c, source_url=source_url, table_md_by_id=table_md_by_id, list_depth=list_depth)
        for c in node.children
    )
    if name in ("div", "section", "article", "main"):
        return f"\n{inner}\n" if inner.strip() else ""
    return inner


def parse_html_document(
    html: str,
    *,
    source_type: str = "html",
    source_url: Optional[str] = None,
    include_tables: bool = True,
    include_links: bool = True,
    max_markdown_chars: int = 100_000,
) -> DocumentPayload:
    """Deterministically parse HTML into validated JSON metadata, tables, links, and LLM Markdown."""
    raw_len = len(html)
    warnings: List[str] = []

    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        soup = BeautifulSoup(html, "html.parser")
        warnings.append("Fallback to html.parser due to lxml parsing issue.")

    metadata = _extract_metadata(soup, source_url=source_url)
    main_container = _select_main_container(soup)
    _strip_noise(main_container)

    # Extract tables before markdown rendering so tables render cleanly inline AND in structured JSON
    tables: List[ExtractedTable] = []
    table_md_by_id: Dict[int, str] = {}
    for table_tag in main_container.find_all("table"):
        # Skip inner nested tables that belong to an outer table already captured
        if table_tag.find_parent("table") is not None:
            continue
        norm = normalize_html_table(table_tag, index=len(tables))
        if norm is not None:
            table_md_by_id[id(table_tag)] = norm.markdown
            if include_tables:
                tables.append(norm)

    # Extract headings outline
    headings: List[Dict[str, Any]] = []
    for h_tag in main_container.find_all(["h1", "h2", "h3", "h4", "h5", "h6"]):
        txt = _clean_inline(h_tag.get_text(" ", strip=True))
        if txt:
            headings.append({"level": int(h_tag.name[1]), "text": txt})

    # Extract deduplicated links
    links: List[ExtractedLink] = []
    if include_links:
        seen_hrefs = set()
        for a_tag in main_container.find_all("a", href=True):
            href = str(a_tag["href"]).strip()
            if not href or href.lower().startswith(("javascript:", "#")):
                continue
            abs_href = urljoin(source_url, href) if source_url else href
            if abs_href in seen_hrefs:
                continue
            seen_hrefs.add(abs_href)
            label = _clean_inline(a_tag.get_text(" ", strip=True)) or abs_href
            links.append(ExtractedLink(text=label, href=abs_href))

    raw_md = _node_to_markdown(main_container, source_url=source_url, table_md_by_id=table_md_by_id)
    cleaned_lines = [line.rstrip() for line in raw_md.splitlines()]
    markdown = MULTI_NEWLINE_RE.sub("\n\n", "\n".join(cleaned_lines)).strip()

    if metadata.title and not markdown.startswith("# "):
        markdown = f"# {metadata.title}\n\n{markdown}" if markdown else f"# {metadata.title}"

    if len(markdown) > max_markdown_chars:
        markdown = markdown[:max_markdown_chars].rstrip() + "\n\n...[truncated]"
        warnings.append(f"Markdown truncated to {max_markdown_chars} characters.")

    clean_text = MULTI_NEWLINE_RE.sub("\n\n", "\n".join(_clean_inline(line) for line in main_container.get_text("\n").splitlines() if line.strip())).strip()

    raw_tokens = _estimate_tokens(html)
    md_tokens = _estimate_tokens(markdown)
    reduction_pct = round(max(0.0, (1.0 - (md_tokens / raw_tokens)) * 100.0), 2) if raw_tokens > 0 else 0.0

    stats = ContentStats(
        raw_input_chars=raw_len,
        clean_text_chars=len(clean_text),
        markdown_chars=len(markdown),
        word_count=len(clean_text.split()),
        estimated_raw_tokens=raw_tokens,
        estimated_markdown_tokens=md_tokens,
        token_reduction_pct=reduction_pct,
        table_count=len(tables),
        link_count=len(links),
        heading_count=len(headings),
    )

    return DocumentPayload(
        source_type="url" if source_type == "url" else "html",
        source_url=source_url,
        metadata=metadata,
        headings=headings,
        content_text=clean_text,
        markdown=markdown,
        tables=tables,
        links=links,
        stats=stats,
        validation_warnings=warnings,
    )


def parse_plain_text_document(
    text: str,
    *,
    max_markdown_chars: int = 100_000,
) -> DocumentPayload:
    """Normalize plain text (or pipe-delimited text) into DocumentPayload."""
    raw_len = len(text)
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").splitlines()]
    normalized = MULTI_NEWLINE_RE.sub("\n\n", "\n".join(lines)).strip()

    warnings: List[str] = []
    if len(normalized) > max_markdown_chars:
        normalized = normalized[:max_markdown_chars].rstrip() + "\n\n...[truncated]"
        warnings.append(f"Markdown truncated to {max_markdown_chars} characters.")

    # Infer title from first non-empty line if short
    first_line = next((l.strip("# ").strip() for l in lines if l.strip()), None)
    title = first_line if first_line and len(first_line) <= 120 else None

    headings: List[Dict[str, Any]] = []
    for l in lines:
        m = re.match(r"^(#{1,6})\s+(.+)$", l.strip())
        if m:
            headings.append({"level": len(m.group(1)), "text": m.group(2).strip()})

    raw_tokens = _estimate_tokens(text)
    md_tokens = _estimate_tokens(normalized)
    reduction_pct = round(max(0.0, (1.0 - (md_tokens / raw_tokens)) * 100.0), 2) if raw_tokens > 0 else 0.0

    return DocumentPayload(
        source_type="text",
        source_url=None,
        metadata=ExtractedMetadata(title=title),
        headings=headings,
        content_text=normalized,
        markdown=normalized,
        tables=[],
        links=[],
        stats=ContentStats(
            raw_input_chars=raw_len,
            clean_text_chars=len(normalized),
            markdown_chars=len(normalized),
            word_count=len(normalized.split()),
            estimated_raw_tokens=raw_tokens,
            estimated_markdown_tokens=md_tokens,
            token_reduction_pct=reduction_pct,
            table_count=0,
            link_count=0,
            heading_count=len(headings),
        ),
        validation_warnings=warnings,
    )
