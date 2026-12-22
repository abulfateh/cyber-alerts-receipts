"""Cyber Alerts receipts collector (read-only evidence for the monitoring task).

Reads official feeds directly, records exactly what was served and when, follows
pagination, and states per axis how far back a contiguous chain from a fresh head
was proven. It never decides publication and never touches the app repository.

Python standard library only. Run: python3 -I -B collector/collect.py
"""
from __future__ import annotations
import datetime as dt
import email.utils
import hashlib
import json
import os
import pathlib
import re
import time
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlsplit
import xml.etree.ElementTree as ET
from html import unescape

ROOT = pathlib.Path(__file__).resolve().parent.parent
UA = "cyber-alerts-receipts/1.0 (+https://github.com/abulfateh/cyber-alerts-receipts)"
MAX_BYTES = 5 * 1024 * 1024
RAW_KEEP_MAX = 2 * 1024 * 1024
ATOM = "{http://www.w3.org/2005/Atom}"
SITEMAP = "{http://www.sitemaps.org/schemas/sitemap/0.9}"
COLLECTOR_VERSION = "1.6.0"
FEED_PATHS = {
    # Fortinet: the PSIRT policy page lists fortiguard.fortinet.com/rss/ir.xml, which answers
    # 302 to filestore.fortinet.com/fortiguard/rss/ir.xml (observed 20 Dec 2026).
    "fortiguard.fortinet.com": {"/rss/ir.xml"},
    "filestore.fortinet.com": {"/fortiguard/rss/ir.xml"},
    "chromereleases.googleblog.com": {"/feeds/posts/default"},
    "feeds.feedburner.com": {"/GoogleChromeReleases"},
    # Blogger pagination for the Chrome Releases blog only (blog ID bound).
    "www.blogger.com": {"/feeds/8982037438137564684/posts/default"},
    # v1.1.0 batch: official feeds, exact paths only.
    "news-web.php.net": {"/group.php"},
    "www.php.net": {"/feed.atom"},
    "www.bleepingcomputer.com": {"/feed/"},
    "www.securityweek.com": {"/feed/"},
    "blog.talosintelligence.com": {"/rss/"},
    "unit42.paloaltonetworks.com": {"/feed/"},
    "sec.cloudapps.cisco.com": {"/security/center/psirtrss20/CiscoSecurityAdvisory.xml"},
    "www.cisa.gov": {"/cybersecurity-advisories/all.xml"},
    "cert.europa.eu": {"/publications/security-advisories-rss"},
    # v1.3.0: Unit 42 WordPress REST API, and probe-only routes (raw bytes kept, never credited).
    "msrc.microsoft.com": {"/csaf/advisories/changes.csv", "/csaf/vex/changes.csv"},
    "cloudblog.withgoogle.com": {"/topics/threat-intelligence/rss/"},
}
FEED_PATHS["unit42.paloaltonetworks.com"].add("/wp-json/wp/v2/posts")
# v1.4.0: NCSC sitemap (index and its pages, same path with ?page=N), CISA CSAF OT change index
# (exact file on raw.githubusercontent.com), and probe-only ACSC RSS routes.
FEED_PATHS["www.ncsc.gov.uk"] = {"/sitemap.xml"}
FEED_PATHS["raw.githubusercontent.com"] = {"/cisagov/CSAF/develop/csaf_files/OT/white/changes.csv"}
FEED_PATHS["www.cyber.gov.au"] = {"/rss/alerts", "/rss/advisories"}
FEED_PATHS["feeds.feedburner.com"].add("/TheHackersNews")
# v1.5.0: Apple security releases index and its release notes; CISA per-type feeds and their item pages.
FEED_PATHS["support.apple.com"] = {"/en-us/100100"}
FEED_PATHS["www.cisa.gov"] |= {"/cybersecurity-advisories/cybersecurity-advisories.xml",
                               "/cybersecurity-advisories/analysis-reports.xml", "/cybersecurity-advisories/alerts.xml"}
# v1.5.1: probe-only routes for Singapore CSA (sitemap) and Saudi NCA (security warnings list and one warning).
FEED_PATHS["www.csa.gov.sg"] = {"/sitemap.xml"}
FEED_PATHS["nca.gov.sa"] = {"/en/cert/"}
PAGE_PATTERNS = {
    "support.apple.com": re.compile(r"/en-us/\d{5,7}"),
    "www.cisa.gov": re.compile(r"/news-events/(?:cybersecurity-advisories/aa\d{2}-\d{3}[a-z](?:-\d{1,2})?"
                               r"|analysis-reports/ar\d{2}-\d{3}[a-z](?:-\d{1,2})?|alerts/\d{4}/\d{2}/\d{2}/[a-z0-9-]{1,200})"),
}
FORTINET_HOSTS = {"fortiguard.fortinet.com", "filestore.fortinet.com"}
CHROME_HOSTS = {"chromereleases.googleblog.com", "feeds.feedburner.com", "www.blogger.com"}
SINGLE_HOSTS = {"news-web.php.net", "www.php.net", "www.bleepingcomputer.com", "www.securityweek.com",
                "blog.talosintelligence.com", "unit42.paloaltonetworks.com", "sec.cloudapps.cisco.com",
                "www.cisa.gov", "cert.europa.eu", "msrc.microsoft.com", "cloudblog.withgoogle.com",
                "www.ncsc.gov.uk", "raw.githubusercontent.com", "www.cyber.gov.au", "support.apple.com",
                "www.csa.gov.sg", "nca.gov.sa"}

def allowed_feed_url(url: str, hosts=None) -> bool:
    try:
        u = urlsplit(url)
        return bool(u.scheme == "https" and u.hostname in FEED_PATHS
                and (hosts is None or u.hostname in hosts)
                and (u.path in FEED_PATHS[u.hostname]
                     or (u.hostname in PAGE_PATTERNS and not u.query and PAGE_PATTERNS[u.hostname].fullmatch(u.path)))
                and u.port in (None, 443)
                and not u.username and not u.password and not u.fragment)
    except (ValueError, TypeError):
        return False

def source_hosts(url: str) -> set[str]:
    host = urlsplit(url).hostname
    if host in FORTINET_HOSTS:
        return FORTINET_HOSTS
    if host in CHROME_HOSTS:
        return CHROME_HOSTS
    if host in SINGLE_HOSTS:
        return {host}                      # redirects may stay on the same host and an allowed path only
    return set()


def sanitized(url: str) -> str:
    """Scheme, host and path only: no query, credentials or fragment are recorded."""
    try:
        u = urlsplit(url)
        return f"{u.scheme}://{u.hostname}{u.path}"
    except (ValueError, TypeError):
        return "unparseable"


class ScopeRedirect(ValueError):
    def __init__(self, code: int, target: str):
        super().__init__("redirect leaves authorized feed scope")
        self.code, self.target = code, target


class FeedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        hops = getattr(req, "hops", [])
        hops.append({"status": code, "target": sanitized(newurl)})
        if not allowed_feed_url(newurl, source_hosts(req.full_url)):
            raise ScopeRedirect(code, sanitized(newurl))      # recorded, never followed
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.hops = hops
        return new

OPENER = urllib.request.build_opener(FeedRedirect())


def clean_label(value) -> str | None:
    v = (value if isinstance(value, str) else "").strip().lower()[:40]
    return v if v and v.isascii() and all(c.isalnum() or c == "-" for c in v) else None


def read_tick() -> dict:
    """ticks/tick.json, written by the hourly dispatcher task. Used only for push-triggered runs."""
    try:
        d = json.loads((ROOT / "ticks" / "tick.json").read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def dispatch_trigger() -> str | None:
    """Who started the run: the workflow_dispatch input, or the tick file for a push run.
    Lowercase ASCII letters, digits and '-' only."""
    if os.environ.get("GITHUB_EVENT_NAME") == "push":
        return clean_label(read_tick().get("trigger"))
    return clean_label(os.environ.get("DISPATCH_TRIGGER"))


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def iso(d: dt.datetime | None) -> str | None:
    if d is None:
        return None
    return d.astimezone(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


NAMED_ZONES = {" CEST": " +0200", " CET": " +0100"}


def parse_time(text: str | None) -> dt.datetime | None:
    if not text:
        return None
    text = text.strip()
    for name, offset in NAMED_ZONES.items():
        if text.endswith(name):
            text = text[: -len(name)] + offset
            break
    try:
        d = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        try:
            d = email.utils.parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return None
    if d.tzinfo is None:
        return None                       # a time without a zone cannot be placed in UTC
    return d


# ---------------- fetch ----------------
def fetch(url: str) -> dict:
    """One GET. Returns the evidence for this response, including the raw bytes (not serialized)."""
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/atom+xml, application/rss+xml, application/xml;q=0.9, */*;q=0.1"})
    req.hops = []
    started = utc_now()
    out = {"request_url": url, "requested_at": started, "redirects": req.hops}
    try:
        if not allowed_feed_url(url):
            raise ValueError("request leaves authorized feed scope")
        with OPENER.open(req, timeout=25) as resp:
            body = resp.read(MAX_BYTES + 1)
            out.update(status=resp.status, final_url=resp.geturl(),
                       date_header=resp.headers.get("Date"), last_modified=resp.headers.get("Last-Modified"),
                       etag=resp.headers.get("ETag"), content_type=resp.headers.get("Content-Type"))
            if resp.headers.get("Age") is not None:
                out["age"] = resp.headers.get("Age")
    except urllib.error.HTTPError as e:
        out.update(status=e.code, final_url=e.geturl(), date_header=e.headers.get("Date") if e.headers else None,
                   retry_after=e.headers.get("Retry-After") if e.headers else None, error=f"HTTP {e.code}")
        body = b""
    except ScopeRedirect as e:
        out.update(status=None, redirect_status=e.code, redirect_target=e.target, error=f"ScopeRedirect: {e}")
        body = b""
    except Exception as e:                # network, TLS, timeout: record, never guess
        out.update(status=None, error=f"{type(e).__name__}: {e}"[:300])
        body = b""
    out["retrieved_at"] = utc_now()
    if len(body) > MAX_BYTES:
        out["error"] = "response larger than 5 MB, not parsed"
        body = b""
    out["bytes"] = len(body)
    out["sha256"] = hashlib.sha256(body).hexdigest() if body else None
    out["_body"] = body
    return out


# ---------------- parse ----------------
REVISED = re.compile(r"Revised on (\d{4}-\d{2}-\d{2})\b")


def parse_naive(text: str | None) -> dt.datetime | None:
    """A date and time written without any zone, e.g. Cisco's "2026-12-17 20:53:21.0"."""
    if not text:
        return None
    try:
        d = dt.datetime.fromisoformat(text.strip())
    except ValueError:
        return None
    return d if d.tzinfo is None else None


def naive_latest_bound(d: dt.datetime | None) -> str | None:
    """A wall-clock time in an unknown zone (UTC-12 to UTC+14) happened in UTC no later than +12 h."""
    return iso(d.replace(tzinfo=dt.timezone.utc) + dt.timedelta(hours=12)) if d else None


def latest_bound(day: str | None) -> str | None:
    """A date without a time zone happened, in UTC, no later than the next day at 12:00
    (the most western zone, UTC-12, starts the next day 12 hours after UTC midnight)."""
    if not day:
        return None
    try:
        d = dt.datetime.fromisoformat(day).replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None
    return iso(d + dt.timedelta(days=1, hours=12))


def parse_feed(body: bytes) -> dict:
    upper = body.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper or b"\x00" in body:
        raise ValueError("document type declarations are refused")
    root = ET.fromstring(body)
    rows, nxt = [], None
    if root.tag == ATOM + "feed":
        for link in root.findall(ATOM + "link"):
            if link.get("rel") == "next":
                nxt = link.get("href")
        for e in root.findall(ATOM + "entry"):
            alt = next((l.get("href") for l in e.findall(ATOM + "link") if l.get("rel") == "alternate"), None)
            rows.append({"id": (e.findtext(ATOM + "id") or "").strip(),
                         "title": (e.findtext(ATOM + "title") or "").strip()[:200],
                         "link": (alt or "")[:300] or None,
                         "published": iso(parse_time(e.findtext(ATOM + "published"))),
                         "updated": iso(parse_time(e.findtext(ATOM + "updated")))})
        kind = "atom"
    elif root.tag == "rss":
        ch = root.find("channel")
        for it in (ch.findall("item") if ch is not None else []):
            ident = (it.findtext("guid") or it.findtext("link") or "").strip()
            pub = parse_time(it.findtext("pubDate"))
            revised = REVISED.findall(it.findtext("description") or "")
            row = {"id": ident, "title": (it.findtext("title") or "").strip()[:200],
                   "link": ((it.findtext("link") or "").strip()[:300] or None),
                   "published": iso(pub), "updated": None,
                   "published_local_date": pub.date().isoformat() if pub else None,
                   "revised_count": len(revised),
                   "revised_date": revised[0] if len(revised) == 1 else None}
            row["revised_latest_utc"] = latest_bound(row["revised_date"])
            row["published_latest_utc"] = latest_bound(row["published_local_date"])
            naive = parse_naive(it.findtext("pubDate")) if pub is None else None
            if naive:
                row["time_naive"] = naive.isoformat(timespec="seconds")
                row["version"] = (it.findtext("pubVersion") or "").strip()[:20] or None
                row["revised_latest_utc"] = row["published_latest_utc"] = naive_latest_bound(naive)
            rows.append(row)
        kind = "rss"
    else:
        raise ValueError(f"not an RSS or Atom document: {root.tag[:80]}")
    return {"kind": kind, "rows": rows, "next": nxt}


# ---------------- coverage per axis ----------------
def axis_chain(pages: list[dict], axis: str) -> dict:
    """How far back a contiguous, ordered chain from the head is proven on one axis.

    Rules (same as coverage_ledger.py): rows must be newest-first on the axis; consecutive
    pages must share an ID or be strictly older; an equal timestamp at a page boundary
    without a shared ID is a gap; a repeated page is a blocker. The chain is reported as
    [oldest_proven, head_retrieved_at]. The monitoring task decides whether that closes
    its own window."""
    res = {"axis": axis, "head_retrieved_at": pages[0]["retrieved_at"] if pages else None,
           "oldest_proven": None, "rows_in_chain": 0, "pages_in_chain": 0, "blocker": None}
    if not pages or pages[0].get("error") or not pages[0].get("rows"):
        res["blocker"] = (pages[0].get("error") if pages else None) or "no_rows_at_head"
        return res
    seen, seen_hashes, prev = set(), set(), None
    for p in pages:
        if p.get("error"):
            res["blocker"] = f"page_error: {p['error']}"
            break
        vals = [r.get(axis) for r in p["rows"]]
        if not vals or any(not r.get("id") for r in p["rows"]):
            res["blocker"] = "empty_page_or_missing_row_id"
            break
        if p["sha256"] in seen_hashes:
            res["blocker"] = "repeated_page"
            break
        if any(v is None for v in vals):
            res["blocker"] = f"rows_without_{axis}_time"
            break
        if any(a < b for a, b in zip(vals, vals[1:])):       # ISO UTC strings compare in time order
            res["blocker"] = f"not_ordered_by_{axis}"
            break
        if prev is not None:
            ids_prev = {r["id"] for r in prev["rows"]}
            if not ids_prev & {r["id"] for r in p["rows"]}:
                oldest_prev, newest_cur = min(r[axis] for r in prev["rows"]), max(vals)
                if newest_cur == oldest_prev:
                    res["blocker"] = "equal_timestamp_boundary"
                    break
                if newest_cur > oldest_prev:
                    res["blocker"] = "page_not_older_than_previous"
                    break
        new = {r["id"] for r in p["rows"] if r["id"] not in seen}
        seen.update(new)
        seen_hashes.add(p["sha256"])
        res["rows_in_chain"] += len(new)
        res["pages_in_chain"] += 1
        res["oldest_proven"] = min(vals) if res["oldest_proven"] is None else min(res["oldest_proven"], min(vals))
        prev = p
    return res


def revised_axes(pages: list[dict], axes: list[str]) -> dict:
    """Single-page RSS ordered by a date-only "Revised on" stamp (FortiGuard PSIRT).

    The feed lists the most recently revised advisories first and is cut at a fixed count.
    A first publication carries a revised date equal to its publication date, so every
    advisory published or revised on a day later than the oldest revised day D in the page
    is present. Days at D may be cut off. With an unknown time zone, that proves both axes
    from latest_bound(D) up to the head retrieval time. Rules checked on every run: one
    revised date per row, revised >= published date, non-increasing revised dates, unique IDs."""
    head = pages[0] if pages else None
    blocker, rows = None, []
    if not head or head.get("error") or not head.get("rows"):
        blocker = (head.get("error") if head else None) or "no_rows_at_head"
    elif len(pages) != 1:
        blocker = "multi_page_not_supported"
    else:
        rows = head["rows"]
        dates = [r.get("revised_date") for r in rows]
        if any(not r.get("id") for r in rows):
            blocker = "empty_page_or_missing_row_id"
        elif len({r["id"] for r in rows}) != len(rows):
            blocker = "duplicate_row_id"
        elif any(r.get("revised_count") != 1 for r in rows):
            blocker = "rows_without_single_revised_date"
        elif any(not r.get("published_local_date") for r in rows):
            blocker = "rows_without_published_time"
        elif any(r["revised_date"] < r["published_local_date"] for r in rows):
            blocker = "revised_before_published"
        elif any(a < b for a, b in zip(dates, dates[1:])):
            blocker = "not_ordered_by_revised"
    out = {}
    for a in axes:
        res = {"axis": a, "head_retrieved_at": head["retrieved_at"] if head else None, "oldest_proven": None,
               "rows_in_chain": 0, "pages_in_chain": 0, "blocker": blocker, "precision": "date"}
        if not blocker:
            res.update(oldest_proven=latest_bound(min(r["revised_date"] for r in rows)),
                       rows_in_chain=len(rows), pages_in_chain=1)
        out[a] = res
    return out


def naive_time_axes(pages: list[dict], axes: list[str]) -> dict:
    """Single-page RSS whose zone-less pubDate is the time of the latest version (Cisco PSIRT).

    The feed lists the most recently published or revised advisories first and is cut at a
    fixed count; a first publication (version 1.0) appears at its publication time. Every
    publication or revision later than the oldest listed time t is present (ties at t may be
    cut). With an unknown zone, both axes are proven from t + 12 h (UTC) to the head
    retrieval time. Checked on every run: a parsed time on every row, unique IDs, order."""
    head = pages[0] if pages else None
    blocker, rows = None, []
    if not head or head.get("error") or not head.get("rows"):
        blocker = (head.get("error") if head else None) or "no_rows_at_head"
    elif len(pages) != 1:
        blocker = "multi_page_not_supported"
    else:
        rows = head["rows"]
        times = [r.get("time_naive") for r in rows]
        if any(not r.get("id") for r in rows) or len({r["id"] for r in rows}) != len(rows):
            blocker = "missing_or_duplicate_row_id"
        elif any(t is None for t in times):
            blocker = "rows_without_naive_time"
        elif any(a < b for a, b in zip(times, times[1:])):
            blocker = "not_ordered_by_time"
    out = {}
    for a in axes:
        res = {"axis": a, "head_retrieved_at": head["retrieved_at"] if head else None, "oldest_proven": None,
               "rows_in_chain": 0, "pages_in_chain": 0, "blocker": blocker, "precision": "naive_time"}
        if not blocker:
            res.update(oldest_proven=naive_latest_bound(dt.datetime.fromisoformat(min(r["time_naive"] for r in rows))),
                       rows_in_chain=len(rows), pages_in_chain=1)
        out[a] = res
    return out


def split_axes(pages: list[dict], axes: list[str], seq_pattern: str | None = None) -> dict:
    """Single-page feed whose order may contain local inversions.

    Rows are taken in document order (or by sequence number, newest first, when seq_pattern is
    given: the numbers must then be unique and consecutive). The proven boundary is the largest
    prefix whose oldest time is strictly newer than every time after it: the rows after the
    split are all older, so the feed behaves as newest-first at that boundary. The whole page
    counts only when its last row is its oldest. oldest_proven is the oldest time inside
    that prefix."""
    head = pages[0] if pages else None
    out = {}
    for a in axes:
        res = {"axis": a, "head_retrieved_at": head["retrieved_at"] if head else None, "oldest_proven": None,
               "rows_in_chain": 0, "pages_in_chain": 0, "blocker": None}
        out[a] = res
        if not head or head.get("error") or not head.get("rows"):
            res["blocker"] = (head.get("error") if head else None) or "no_rows_at_head"
            continue
        rows = list(head["rows"])
        if any(not r.get("id") for r in rows) or len({r["id"] for r in rows}) != len(rows):
            res["blocker"] = "missing_or_duplicate_row_id"
            continue
        if seq_pattern:
            rx = re.compile(seq_pattern)
            nums = []
            for r in rows:
                m = rx.search(r.get("link") or r["id"])
                nums.append(int(m.group(1)) if m else None)
            if any(n is None for n in nums) or len(set(nums)) != len(nums):
                res["blocker"] = "rows_without_unique_sequence"
                continue
            if max(nums) - min(nums) + 1 != len(nums):
                res["blocker"] = "sequence_gap"
                continue
            for r, n in zip(rows, nums):
                r["seq"] = n
            rows.sort(key=lambda r: -r["seq"])
        vals = [r.get(a) for r in rows]
        if any(v is None for v in vals):
            res["blocker"] = f"rows_without_{a}_time"
            continue
        best = None
        for m in range(1, len(vals) + 1):
            if (m == len(vals) and vals[-1] == min(vals)) or (m < len(vals) and min(vals[:m]) > max(vals[m:])):
                best = m
        if best is None:
            res["blocker"] = f"no_clean_split_on_{a}"
            continue
        res.update(oldest_proven=min(vals[:best]), rows_in_chain=best, pages_in_chain=1)
        if best < len(vals):
            res["rows_after_split"] = len(vals) - best
    return out


def parse_wp_rest(body: bytes) -> dict:
    """WordPress REST /wp/v2/posts list: date_gmt and modified_gmt are UTC without a zone suffix."""
    data = json.loads(body)
    if not isinstance(data, list):
        raise ValueError("not a WordPress post list")
    rows = []
    for p in data:
        if not isinstance(p, dict):
            raise ValueError("not a WordPress post object")
        def utc(v):
            d = parse_naive(v) if isinstance(v, str) else None
            return iso(d.replace(tzinfo=dt.timezone.utc)) if d else None
        rows.append({"id": str(p.get("id") or ""), "link": (p.get("link") or "")[:300] or None,
                     "title": ((p.get("title") or {}).get("rendered") or "")[:200] if isinstance(p.get("title"), dict) else "",
                     "published": utc(p.get("date_gmt")), "updated": utc(p.get("modified_gmt"))})
    return {"kind": "wp_rest", "rows": rows, "next": None}


def csv_index_excerpt(body: bytes, retrieved_at: str, lookback_hours: int, min_rows: int = 200, max_rows: int = 3000,
                      link_base: str = "https://msrc.microsoft.com/csaf/"):
    """MSRC CSAF changes.csv: one line per document, "path","last change time UTC", newest first.
    Keep an exact prefix of the file: every line newer than retrieved_at - lookback, at least
    min_rows lines, plus one older line; never more than max_rows lines. Returns (excerpt, rows)."""
    text = body.decode("utf-8-sig")
    boundary = iso(parse_time(retrieved_at) - dt.timedelta(hours=lookback_hours))
    lines = text.splitlines(keepends=True)
    rows, cut = [], 0
    for line in lines[:max_rows]:
        parts = [p.strip().strip('"') for p in line.rstrip("\r\n").split(",")]
        if len(parts) != 2:
            raise ValueError("change index line is not two fields")
        t = parse_time(parts[1])
        rows.append({"id": parts[0], "link": f"{link_base}{parts[0]}" if parts[0] else None,
                     "time_utc": iso(t) if t else None})
        cut += 1
        if len(rows) >= min_rows and rows[-1]["time_utc"] and rows[-1]["time_utc"] < boundary:
            break
    prefix = "".join(lines[:cut])
    bom = b"\xef\xbb\xbf" if body.startswith(b"\xef\xbb\xbf") else b""
    excerpt = bom + prefix.encode("utf-8")
    if not body.startswith(excerpt):
        raise ValueError("excerpt is not an exact prefix")
    return excerpt, rows


def slack_time_axes(pages: list[dict], axes: list[str], slack_hours: float) -> dict:
    """Single-page list ordered by a last-change time stamped with up to slack_hours of rounding
    (MSRC advisories use the start of the release day). Every change at a UTC time later than
    oldest stamp + slack is listed. Each row's latest bound is its stamp + slack."""
    head = pages[0] if pages else None
    blocker, rows = None, []
    if not head or head.get("error") or not head.get("rows"):
        blocker = (head.get("error") if head else None) or "no_rows_at_head"
    else:
        rows = head["rows"]
        ts = [r.get("time_utc") for r in rows]
        if any(not r.get("id") for r in rows) or len({r["id"] for r in rows}) != len(rows):
            blocker = "missing_or_duplicate_row_id"
        elif any(t is None for t in ts):
            blocker = "rows_without_time"
        elif any(a < b for a, b in zip(ts, ts[1:])):
            blocker = "not_ordered_by_time"
    slack = dt.timedelta(hours=slack_hours)
    for r in rows:
        if r.get("time_utc"):
            r["revised_latest_utc"] = r["published_latest_utc"] = iso(parse_time(r["time_utc"]) + slack)
    out = {}
    for a in axes:
        res = {"axis": a, "head_retrieved_at": head["retrieved_at"] if head else None, "oldest_proven": None,
               "rows_in_chain": 0, "pages_in_chain": 0, "blocker": blocker, "slack_hours": slack_hours}
        if not blocker:
            res.update(oldest_proven=iso(parse_time(min(r["time_utc"] for r in rows)) + slack),
                       rows_in_chain=len(rows), pages_in_chain=1)
        out[a] = res
    return out


def latest_change_axes(pages: list[dict], axes: list[str]) -> dict:
    """Single-page RSS whose pubDate (with a zone) is the time of the latest version (CERT-EU).

    The feed lists the most recently published or revised advisories first and is cut at a
    fixed count; a revision moves an advisory back to the top with the revision time. Every
    publication or revision later than the oldest listed time t is present (ties at t may be
    cut). Both axes are proven from t to the head retrieval time. Checked on every run: a
    zoned time on every row, unique IDs, newest-first order."""
    head = pages[0] if pages else None
    blocker, rows = None, []
    if not head or head.get("error") or not head.get("rows"):
        blocker = (head.get("error") if head else None) or "no_rows_at_head"
    elif len(pages) != 1:
        blocker = "multi_page_not_supported"
    else:
        rows = head["rows"]
        times = [r.get("published") for r in rows]
        if any(not r.get("id") for r in rows) or len({r["id"] for r in rows}) != len(rows):
            blocker = "missing_or_duplicate_row_id"
        elif any(t is None for t in times):
            blocker = "rows_without_time"
        elif any(a < b for a, b in zip(times, times[1:])):
            blocker = "not_ordered_by_time"
    for r in rows:
        if r.get("published"):
            r["revised_latest_utc"] = r["published_latest_utc"] = r["published"]
    out = {}
    for a in axes:
        res = {"axis": a, "head_retrieved_at": head["retrieved_at"] if head else None, "oldest_proven": None,
               "rows_in_chain": 0, "pages_in_chain": 0, "blocker": blocker, "precision": "time_latest_version"}
        if not blocker:
            res.update(oldest_proven=min(r["published"] for r in rows), rows_in_chain=len(rows), pages_in_chain=1)
        out[a] = res
    return out


def parse_sitemap(body: bytes) -> dict:
    upper = body.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper or b"\x00" in body:
        raise ValueError("document type declarations are refused")
    root = ET.fromstring(body)
    if root.tag == SITEMAP + "sitemapindex":
        return {"kind": "sitemapindex", "rows": [],
                "children": [(s.findtext(SITEMAP + "loc") or "").strip() for s in root.findall(SITEMAP + "sitemap")]}
    if root.tag == SITEMAP + "urlset":
        rows = []
        for u in root.findall(SITEMAP + "url"):
            loc = (u.findtext(SITEMAP + "loc") or "").strip()
            rows.append({"id": loc, "link": loc[:300] or None, "lastmod": iso(parse_time(u.findtext(SITEMAP + "lastmod")))})
        return {"kind": "urlset", "rows": rows, "children": []}
    raise ValueError(f"not a sitemap document: {root.tag[:80]}")


def http_time(text: str | None) -> dt.datetime | None:
    try:
        d = email.utils.parsedate_to_datetime(text) if text else None
    except (TypeError, ValueError):
        return None
    return d if d is not None and d.tzinfo is not None else None


def collect_sitemap(src: dict, lookback_hours: int) -> tuple[dict, list[tuple[str, bytes]]]:
    """A complete sitemap with a lastmod time per page (NCSC, Drupal simple_sitemap).

    The index and every page it lists are read. The listing is complete, so every page in
    scope (path_prefix) that was published or changed after time T, up to the time the sitemap
    was generated, has lastmod > T: both axes are proven over [head - lookback_hours, head].
    head is the earliest of the first retrieval time and every page's Last-Modified header (the
    generation time), so a change made after generation is never counted as covered.
    Checked on every run: every page read and parsed, a generation time on every page, a zoned
    lastmod on every row in scope, unique row IDs. Only rows in scope are kept in the receipt."""
    pages, raws, blocker = [], [], None
    prefix, host = src["path_prefix"], urlsplit(src["url"]).hostname
    targets, first = [src["url"]], True
    while targets:
        url = targets.pop(0)
        if not first:
            time.sleep(1)
        ev = fetch(url)
        body = ev.pop("_body")
        if body and ev.get("status") == 200:
            try:
                parsed = parse_sitemap(body)
                if first and parsed["kind"] != "sitemapindex":
                    raise ValueError("the route must be a sitemap index")
                if not first and parsed["kind"] != "urlset":
                    raise ValueError("a listed sitemap page is not a urlset")
                in_scope = [r for r in parsed["rows"]
                            if urlsplit(r["id"]).hostname == host and urlsplit(r["id"]).path.startswith(prefix)]
                ev.update(kind=parsed["kind"], next=None, rows=in_scope, rows_total=len(parsed["rows"]))
                if len(body) <= RAW_KEEP_MAX:
                    raws.append((ev["sha256"], body))
                else:
                    ev["raw_not_kept"] = "larger than 2 MB"
                if first:
                    children = parsed["children"]
                    if not children:
                        blocker = "empty_sitemap_index"
                    elif len(children) > src.get("max_pages", 10):
                        blocker = "too_many_sitemap_pages"
                    elif any(not allowed_feed_url(c, {host}) for c in children):
                        blocker = "continuation_leaves_authorized_feed_scope"
                    else:
                        targets = list(children)
            except (ET.ParseError, ValueError, TypeError) as e:
                ev["error"] = f"parse: {e}"[:300]
        elif not ev.get("error"):
            ev["error"] = f"HTTP {ev.get('status')}"
        pages.append(ev)
        first = False
        if ev.get("error") or blocker:
            break
    rows = [r for p in pages for r in p.get("rows", [])]
    gen = [http_time(p.get("last_modified")) for p in pages]
    head = None
    if not blocker:
        if any(p.get("error") for p in pages):
            blocker = f"page_error: {next(p['error'] for p in pages if p.get('error'))}"
        elif len(pages) < 2:
            blocker = "no_sitemap_pages"
        elif any(g is None for g in gen):
            blocker = "no_generation_time"
        elif not rows:
            blocker = "no_rows_in_scope"
        elif any(r.get("lastmod") is None for r in rows):
            blocker = "rows_without_lastmod"
        elif len({r["id"] for r in rows}) != len(rows):
            blocker = "duplicate_row_id"
        else:
            head = min([parse_time(pages[0]["retrieved_at"])] + gen)
    for r in rows:
        if r.get("lastmod"):
            r["revised_latest_utc"] = r["published_latest_utc"] = r["lastmod"]
    axes = {}
    for a in src["axes"]:
        res = {"axis": a, "head_retrieved_at": iso(head) if head else (pages[0]["retrieved_at"] if pages else None),
               "oldest_proven": None, "rows_in_chain": 0, "pages_in_chain": 0, "blocker": blocker,
               "precision": "complete_listing", "retrieved_at": pages[0]["retrieved_at"] if pages else None,
               "generated_at": iso(min(gen)) if gen and all(g is not None for g in gen) else None}
        if not blocker:
            res.update(oldest_proven=iso(head - dt.timedelta(hours=lookback_hours)), rows_in_chain=len(rows),
                       pages_in_chain=len(pages))
        axes[a] = res
    return {"id": src["id"], "check": src["check"], "route": src["route"], "scope_note": src["scope_note"],
            "axes": axes, "pages": pages, "stopped_reason": "sitemap_read" if not blocker else "sitemap_blocked",
            "declared_end": not blocker}, raws


APPLE_DATE = re.compile(rb"dateTime=([A-Z][a-z]+ \d{1,2}, \d{4})\s*itemprop=['\"]datePublished['\"]")
CISA_DATE = re.compile(rb'<div\s+class="c-field__label">(Last Revised|Release Date)</div>\s*<div class="c-field__content">'
                       rb'<time datetime="(\d{4}-\d{2}-\d{2})T[^"]*">')


def day_iso(d: dt.date, hours: int = 0) -> str:
    return iso(dt.datetime(d.year, d.month, d.day, tzinfo=dt.timezone.utc) + dt.timedelta(hours=hours))


def read_dated_page(url: str, pattern: re.Pattern, pick) -> tuple[dict, bytes | None, dt.date | None, dt.date | None]:
    """Fetch one page (one retry) and keep only the exact byte range that holds its dates.

    pick(matches) returns (match_for_revised, match_for_published) from all matches of pattern.
    Returns (evidence, excerpt bytes, revised date, published date)."""
    for attempt in (1, 2):
        ev = fetch(url)
        body = ev.pop("_body")
        if body and ev.get("status") == 200:
            break
        if attempt == 1:
            time.sleep(2)
    if not body or ev.get("status") != 200:
        ev.setdefault("error", f"HTTP {ev.get('status')}")
        return ev, None, None, None
    found = list(pattern.finditer(body))
    try:
        rev_m, pub_m = pick(found)
        start = min(rev_m.start(), pub_m.start())
        end = max(rev_m.end(), pub_m.end())
        rev_d, pub_d = pick.dates(rev_m), pick.dates(pub_m)
    except (ValueError, IndexError, TypeError) as e:
        ev["error"] = f"parse: no date on the page ({e})"[:300]
        return ev, None, None, None
    excerpt = body[start:end]
    try:
        ev.update(excerpt_offset=start, excerpt=excerpt.decode("utf-8"))
    except UnicodeDecodeError:
        ev["error"] = "parse: date field is not UTF-8"
        return ev, None, None, None
    return ev, excerpt, rev_d, pub_d


def compact(ev: dict) -> dict:
    """The fields of one page read that go into an inventory bundle."""
    out = {k: ev[k] for k in ("request_url", "status", "retrieved_at", "bytes", "sha256", "excerpt_offset", "excerpt",
                              "error", "redirect_status", "redirect_target") if ev.get(k) is not None}
    if ev.get("redirects"):
        out["redirects"] = ev["redirects"]
    if ev.get("final_url") and ev["final_url"] != ev["request_url"]:
        out["final_url"] = ev["final_url"]
    return out


def bundle_page(records: list[dict], rows: list[dict]) -> tuple[dict, bytes]:
    """One raw document holding every page read of an inventory (its bytes are what the receipt hashes).

    Each record: the page URL, HTTP status, retrieval time, the full response's byte count and SHA-256,
    and the exact byte range (offset and text) that holds the page's date fields."""
    body = json.dumps({"bundle_version": 1, "pages": records}, ensure_ascii=False, indent=0, sort_keys=True).encode("utf-8")
    times = [r["retrieved_at"] for r in records if r.get("retrieved_at")]
    ev = {"kind": "inventory_bundle", "request_url": None, "pages_read": len(records),
          "first_retrieved_at": min(times) if times else None, "last_retrieved_at": max(times) if times else None,
          "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest(), "rows": rows,
          "note": "raw/<sha256>.xml is a JSON bundle of every page read: URL, status, time, full byte count and "
                  "SHA-256, and the exact byte range that holds the date fields"}
    return ev, body


class ApplePick:
    def __call__(self, found):
        if len(found) != 1:
            raise ValueError(f"{len(found)} datePublished fields")
        return found[0], found[0]

    @staticmethod
    def dates(m):
        return dt.datetime.strptime(m.group(1).decode(), "%B %d, %Y").date()


class CisaPick:
    def __call__(self, found):
        by = {}
        for m in found:
            by.setdefault(m.group(1), m)
        if not by:
            raise ValueError("no Release Date or Last Revised field")
        rev = by.get(b"Last Revised") or by[b"Release Date"]
        return rev, by.get(b"Release Date") or rev

    @staticmethod
    def dates(m):
        return dt.date.fromisoformat(m.group(2).decode())


def parse_apple_index(body: bytes) -> list[dict]:
    text = body.decode("utf-8")
    rows, seen = [], {}
    for tr in re.findall(r"<tr>(.*?)</tr>", text, re.S):
        cells = re.findall(r"<td[^>]*>(.*?)</td>", tr, re.S)
        if not cells:
            continue
        if len(cells) != 3:
            raise ValueError("an index row does not have three cells")
        name = re.sub(r"\s+", " ", unescape(re.sub(r"<[^>]+>", " ", cells[0]))).strip()
        m = re.search(r'href="([^"]+)"', cells[0])
        link = urljoin("https://support.apple.com/", unescape(m.group(1))) if m else None
        date_text = unescape(re.sub(r"<[^>]+>", " ", cells[2])).strip()
        d = dt.datetime.strptime(date_text, "%d %b %Y").date()
        base = link or f"{name}|{d.isoformat()}"
        seen[base] = seen.get(base, 0) + 1
        rows.append({"id": base if seen[base] == 1 else f"{base}#{seen[base]}", "title": name[:200], "link": link,
                     "date": d})
    if not rows:
        raise ValueError("no index rows")
    return rows


def inventory_axes(src: dict, head: str | None, blockers: dict, counts: dict, lookback_hours: int) -> dict:
    out = {}
    for a in src["axes"]:
        b = blockers.get(a)
        res = {"axis": a, "head_retrieved_at": head, "oldest_proven": None, "rows_in_chain": 0, "pages_in_chain": 0,
               "blocker": b, "precision": "date_with_bound"}
        if not b:
            res.update(oldest_proven=iso(parse_time(head) - dt.timedelta(hours=lookback_hours)),
                       rows_in_chain=counts.get(a, 0), pages_in_chain=counts.get(a + "_pages", 0))
        out[a] = res
    return out


def collect_apple(src: dict, lookback_hours: int) -> tuple[dict, list[tuple[str, bytes]]]:
    """Apple security releases: the index (100100) and every release note it links.

    The index lists every release since January 2024 with its date (no time). Each note's own
    datePublished is the date of its latest revision (checked on 21 December 2026 against the
    notes' "Entry added/updated" dates). Every note is read on every run, so both axes are proven
    over [head - lookback_hours, head], where head is the index retrieval time (every note is read
    after it). A date d is bounded by d + bound_hours (default 48) for the late-arrival test."""
    bound = src.get("date_bound_hours", 48)
    raws, pages, blockers = [], [], {}
    idx = fetch(src["url"])
    body = idx.pop("_body")
    head = idx["retrieved_at"]
    rows = []
    if body and idx.get("status") == 200:
        try:
            rows = parse_apple_index(body)
            if len(body) <= RAW_KEEP_MAX:
                raws.append((idx["sha256"], body))
            else:
                idx["raw_not_kept"] = "larger than 2 MB"
        except (ValueError, UnicodeDecodeError) as e:
            idx["error"] = f"parse: {e}"[:300]
    elif not idx.get("error"):
        idx["error"] = f"HTTP {idx.get('status')}"
    idx["rows"] = [{"id": r["id"], "title": r["title"], "link": r["link"], "published": day_iso(r["date"]),
                    "published_latest_utc": day_iso(r["date"], bound)} for r in rows]
    pages.append(idx)
    if idx.get("error"):
        blockers = {a: f"index_error: {idx['error']}" for a in src["axes"]}
        return _record(src, pages, blockers, head, {}, lookback_hours), raws
    links = list(dict.fromkeys(r["link"] for r in rows if r["link"]))
    if len(links) > src.get("max_pages", 600):
        blockers = {a: "too_many_notes" for a in src["axes"]}
        return _record(src, pages, blockers, head, {}, lookback_hours), raws
    bad, records, note_rows = [], [], []
    for link in links:
        if not allowed_feed_url(link, {"support.apple.com"}):
            bad.append(link)
            records.append({"request_url": link, "error": "outside the authorized page scope"})
            continue
        time.sleep(src.get("page_pause_seconds", 0.1))
        ev, excerpt, rev_d, _ = read_dated_page(link, APPLE_DATE, ApplePick())
        if excerpt is None:
            bad.append(link)
        else:
            note_rows.append({"id": link, "revised": day_iso(rev_d), "revised_latest_utc": day_iso(rev_d, bound)})
        records.append(compact(ev))
    bev, bbody = bundle_page(records, note_rows)
    pages.append(bev)
    raws.append((bev["sha256"], bbody))
    if bad:
        blockers["revised"] = f"note_pages_failed: {len(bad)} of {len(links)}"
    counts = {"published": len(rows), "published_pages": 1, "revised": len(links) - len(bad), "revised_pages": 1}
    return _record(src, pages, blockers, head, counts, lookback_hours), raws


def collect_cisa_pages(src: dict, lookback_hours: int) -> tuple[dict, list[tuple[str, bytes]]]:
    """CISA feeds for joint cybersecurity advisories, analysis reports and alerts, plus every item page.

    Each feed lists its newest items with a date only (the time is a 12:00 placeholder), newest first.
    Publication is proven from (the oldest listed date + 1 day + 6 hours) because items on the oldest
    date may be cut; the source's value is the latest of its feeds. Every listed item page is read on
    every run; its Last Revised date (or Release Date) proves revisions of the listed items over
    [head - lookback_hours, head]. Dates are bounded by date + bound_hours (default 48)."""
    bound = src.get("date_bound_hours", 48)
    raws, pages, blockers, starts, items = [], [], {}, [], []
    head = None
    for url in src["feeds"]:
        ev = fetch(url)
        body = ev.pop("_body")
        head = head or ev["retrieved_at"]
        if body and ev.get("status") == 200:
            try:
                parsed = parse_feed(body)
                rows = parsed["rows"]
                dates = [parse_time(r["published"]).date() if r.get("published") else None for r in rows]
                if not rows or any(d is None for d in dates):
                    raise ValueError("rows without a date")
                if any(a < b for a, b in zip(dates, dates[1:])):
                    raise ValueError("not ordered by date")
                for r, d in zip(rows, dates):
                    r["published"] = day_iso(d)
                    r["published_latest_utc"] = day_iso(d, bound)
                ev.update(kind=parsed["kind"], rows=rows)
                starts.append(day_iso(min(dates), 30))
                items += [r for r in rows if r.get("link")]
                if len(body) <= RAW_KEEP_MAX:
                    raws.append((ev["sha256"], body))
                else:
                    ev["raw_not_kept"] = "larger than 2 MB"
            except (ET.ParseError, ValueError, TypeError) as e:
                ev["error"] = f"parse: {e}"[:300]
        elif not ev.get("error"):
            ev["error"] = f"HTTP {ev.get('status')}"
        pages.append(ev)
        if ev.get("error"):
            blockers = {a: f"feed_error: {ev['error']}" for a in src["axes"]}
            return _record(src, pages, blockers, head, {}, lookback_hours), raws
        time.sleep(1)
    links = list(dict.fromkeys(r["link"] for r in items))
    bad, records, item_rows = [], [], []
    for link in links:
        if not allowed_feed_url(link, {"www.cisa.gov"}):
            bad.append(link)
            records.append({"request_url": link, "error": "outside the authorized page scope"})
            continue
        time.sleep(src.get("page_pause_seconds", 0.2))
        ev, excerpt, rev_d, pub_d = read_dated_page(link, CISA_DATE, CisaPick())
        if excerpt is None:
            bad.append(link)
        else:
            item_rows.append({"id": link, "revised": day_iso(rev_d), "revised_latest_utc": day_iso(rev_d, bound),
                              "page_release_date": pub_d.isoformat()})
        records.append(compact(ev))
    bev, bbody = bundle_page(records, item_rows)
    pages.append(bev)
    raws.append((bev["sha256"], bbody))
    if bad:
        blockers["revised"] = f"item_pages_failed: {len(bad)} of {len(links)}"
    rec = _record(src, pages, blockers, head, {"published": len(items), "published_pages": len(src["feeds"]),
                                                "revised": len(links) - len(bad), "revised_pages": 1}, lookback_hours)
    pa = rec["axes"].get("published")
    if pa and not pa["blocker"]:
        start = max(starts)
        if parse_time(start) >= parse_time(head):
            pa.update(blocker="no_complete_date_in_feed", oldest_proven=None, rows_in_chain=0, pages_in_chain=0)
        else:
            pa["oldest_proven"] = start
            pa["precision"] = "date_with_bound; oldest listed date may be cut"
    return rec, raws


def _record(src, pages, blockers, head, counts, lookback_hours):
    return {"id": src["id"], "check": src["check"], "route": src["route"], "scope_note": src["scope_note"],
            "axes": inventory_axes(src, head, blockers, counts, lookback_hours), "pages": pages,
            "stopped_reason": "inventory_read" if not blockers else "inventory_blocked", "declared_end": not blockers}


def collect_urlset(src: dict, lookback_hours: int) -> tuple[dict, list[tuple[str, bytes]]]:
    """A single complete sitemap urlset with an exact lastmod per page (Singapore CSA).

    Every page in scope (path_prefix) that was published or changed after T has lastmod > T, so both
    axes are proven over [head - lookback_hours, head], head = retrieval time. The site regenerates
    the sitemap when content changes (observed 22 Dec 2026: Last-Modified 08:04:56Z, newest lastmod
    08:03:34Z); a regeneration delay is covered by the lag allowance in the monitoring task and any
    late row is caught by its pair test. Only rows in scope with lastmod inside the lookback are kept."""
    raws, blocker, rows = [], None, []
    prefix, host = src["path_prefix"], urlsplit(src["url"]).hostname
    ev = fetch(src["url"])
    body = ev.pop("_body")
    head = parse_time(ev["retrieved_at"])
    if body and ev.get("status") == 200:
        try:
            parsed = parse_sitemap(body)
            if parsed["kind"] != "urlset":
                raise ValueError("the route must be a urlset")
            in_scope = [r for r in parsed["rows"]
                        if urlsplit(r["id"]).hostname == host and urlsplit(r["id"]).path.startswith(prefix)]
            if not in_scope:
                blocker = "no_rows_in_scope"
            elif any(r.get("lastmod") is None for r in in_scope):
                blocker = "rows_without_lastmod"
            elif len({r["id"] for r in in_scope}) != len(in_scope):
                blocker = "duplicate_row_id"
            since = head - dt.timedelta(hours=lookback_hours)
            rows = [r for r in in_scope if r.get("lastmod") and parse_time(r["lastmod"]) >= since]
            for r in rows:
                r["revised_latest_utc"] = r["published_latest_utc"] = r["lastmod"]
            ev.update(kind="urlset", next=None, rows=rows, rows_total=len(parsed["rows"]), rows_in_scope=len(in_scope))
            if len(body) <= RAW_KEEP_MAX:
                raws.append((ev["sha256"], body))
            else:
                ev["raw_not_kept"] = "larger than 2 MB"
                blocker = blocker or "raw_not_kept"
        except (ET.ParseError, ValueError, TypeError) as e:
            ev["error"] = f"parse: {e}"[:300]
    elif not ev.get("error"):
        ev["error"] = f"HTTP {ev.get('status')}"
    if ev.get("error"):
        blocker = f"page_error: {ev['error']}"
    axes = {}
    for a in src["axes"]:
        res = {"axis": a, "head_retrieved_at": ev["retrieved_at"], "oldest_proven": None, "rows_in_chain": 0,
               "pages_in_chain": 0, "blocker": blocker, "precision": "complete_listing",
               "sitemap_last_modified": ev.get("last_modified")}
        if not blocker:
            res.update(oldest_proven=iso(head - dt.timedelta(hours=lookback_hours)), rows_in_chain=len(rows), pages_in_chain=1)
        axes[a] = res
    return {"id": src["id"], "check": src["check"], "route": src["route"], "scope_note": src["scope_note"],
            "axes": axes, "pages": [ev], "stopped_reason": "sitemap_read" if not blocker else "sitemap_blocked",
            "declared_end": not blocker}, raws


NCA_LIST = re.compile(rb'<script>self\.__next_f\.push\(\[1,"(?:(?!</script>).)*?\\"list\\":\{\\"content\\":\[(?:(?!</script>).)*?"\]\)</script>', re.S)
SAUDI = dt.timezone(dt.timedelta(hours=3))


def parse_nca_list(element: bytes) -> dict:
    """The page's embedded data element that holds the warnings list (a JSON string in a script push)."""
    m = re.fullmatch(rb'<script>self\.__next_f\.push\(\[1,(".*")\]\)</script>', element, re.S)
    if not m:
        raise ValueError("unexpected list element")
    text = json.loads(m.group(1).decode("utf-8"))
    i = text.find('"list":{"content":[')
    if i < 0:
        raise ValueError("no list in the element")
    obj, _ = json.JSONDecoder().raw_decode(text, i + len('"list":'))
    return obj


def saudi_time(text: str | None) -> dt.datetime | None:
    """NCA times are written without a zone in Saudi time (UTC+3, no daylight saving): the page shows
    lastUpdatedAt 2026-12-22T07:27:08 as "Last Update at: 22/12/2026 - 7:27 am Saudi time"."""
    if not text:
        return None
    d = dt.datetime.fromisoformat(text)
    if d.tzinfo is not None:
        raise ValueError("zoned time where Saudi local time was expected")
    return d.replace(tzinfo=SAUDI).astimezone(dt.timezone.utc)


def collect_nca(src: dict, lookback_hours: int) -> tuple[dict, list[tuple[str, bytes]]]:
    """Saudi NCA security warnings: the first page of the official list (6 newest, by warningDate).

    The receipt keeps only the exact bytes of the page's data element that holds the list. Rows carry
    warningDate (published) and lastUpdatedAt (revised), Saudi time converted to UTC. Publication is
    proven from the oldest listed warningDate when the list is newest first. Revisions are proven only
    for the listed warnings, from the same time (precision listed_items_only)."""
    raws, blocker, rows = [], None, []
    ev = fetch(src["url"])
    body = ev.pop("_body")
    info = {}
    if body and ev.get("status") == 200:
        try:
            found = NCA_LIST.findall(body) and [m.group(0) for m in NCA_LIST.finditer(body)]
            if not found or len(found) != 1:
                raise ValueError(f"{len(found or [])} list data elements")
            element = found[0]
            obj = parse_nca_list(element)
            if obj.get("number") != 0 or not (obj.get("sort") or {}).get("sorted"):
                raise ValueError("not the first sorted page")
            for it in obj.get("content") or []:
                pub, rev = saudi_time(it.get("warningDate")), saudi_time(it.get("lastUpdatedAt"))
                rows.append({"id": f"https://nca.gov.sa/en/cert/{int(it['id'])}/", "link": f"https://nca.gov.sa/en/cert/{int(it['id'])}/",
                             "title": str(it.get("titleEn") or "")[:200], "warning_number": it.get("warningNumber"),
                             "severity": it.get("severityLevel"),
                             "published": iso(pub) if pub else None, "published_latest_utc": iso(pub) if pub else None,
                             "revised": iso(rev) if rev else None, "revised_latest_utc": iso(rev) if rev else None})
            start = body.find(element)
            ev.update(full_bytes=ev["bytes"], full_sha256=ev["sha256"], bytes=len(element),
                      sha256=hashlib.sha256(element).hexdigest(), excerpt_offset=start,
                      excerpt="exact bytes of the page's data element that holds the warnings list",
                      kind="nca_list", next=None, rows=rows)
            raws.append((ev["sha256"], element))
            nums = [r["warning_number"] for r in rows]
            info = {"total_elements": obj.get("totalElements"), "page_size": obj.get("size"),
                    "numbers_consecutive": all(isinstance(a, str) and isinstance(b, str) and a[:5] == b[:5]
                                               and a[5:].isdigit() and b[5:].isdigit() and int(a[5:]) == int(b[5:]) + 1
                                               for a, b in zip(nums, nums[1:]))}
            pubs = [r["published"] for r in rows]
            if not rows:
                blocker = "no_rows_at_head"
            elif any(x is None for x in pubs) or any(r["revised"] is None for r in rows):
                blocker = "rows_without_time"
            elif len({r["id"] for r in rows}) != len(rows):
                blocker = "duplicate_row_id"
            elif any(a < b for a, b in zip(pubs, pubs[1:])):
                blocker = "not_ordered_by_published"
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as e:
            ev["error"] = f"parse: {e}"[:300]
    elif not ev.get("error"):
        ev["error"] = f"HTTP {ev.get('status')}"
    if ev.get("error"):
        blocker = f"page_error: {ev['error']}"
    axes = {}
    for a in src["axes"]:
        res = {"axis": a, "head_retrieved_at": ev["retrieved_at"], "oldest_proven": None, "rows_in_chain": 0,
               "pages_in_chain": 0, "blocker": blocker,
               "precision": "time" if a == "published" else "time; listed_items_only", **info}
        if not blocker:
            res.update(oldest_proven=rows[-1]["published"], rows_in_chain=len(rows), pages_in_chain=1)
        axes[a] = res
    return {"id": src["id"], "check": src["check"], "route": src["route"], "scope_note": src["scope_note"],
            "axes": axes, "pages": [ev], "stopped_reason": "list_read" if not blocker else "list_blocked",
            "declared_end": False}, raws


def collect_source(src: dict, lookback_hours: int) -> tuple[dict, list[tuple[str, bytes]]]:
    if src.get("mode") == "sitemap_urlset":
        return collect_urlset(src, lookback_hours)
    if src.get("mode") == "nca_list":
        return collect_nca(src, lookback_hours)
    if src.get("mode") == "apple_releases":
        return collect_apple(src, lookback_hours)
    if src.get("mode") == "cisa_feeds_and_pages":
        return collect_cisa_pages(src, lookback_hours)
    if src.get("mode") == "sitemap_lastmod":
        return collect_sitemap(src, lookback_hours)
    pages, raws, url = [], [], src["url"]
    stopped = "max_pages"
    boundary = None
    for _ in range(src.get("max_pages", 1)):
        ev = fetch(url)
        body = ev.pop("_body")
        if body and ev.get("status") == 200 and src.get("mode") == "csv_change_index":
            try:
                excerpt, rows = csv_index_excerpt(body, ev["retrieved_at"], lookback_hours,
                                                  link_base=src.get("link_base", "https://msrc.microsoft.com/csaf/"))
                ev.update(full_bytes=ev["bytes"], full_sha256=ev["sha256"], bytes=len(excerpt),
                          sha256=hashlib.sha256(excerpt).hexdigest(), excerpt="exact prefix of the response",
                          kind="csv_change_index", next=None, rows=rows,
                          first_id=rows[0]["id"] if rows else None, last_id=rows[-1]["id"] if rows else None)
                raws.append((ev["sha256"], excerpt))
            except (ValueError, UnicodeDecodeError, TypeError) as e:
                ev["error"] = f"parse: {e}"[:300]
        elif body and ev.get("status") == 200 and src.get("mode") == "probe":
            ev.update(kind="probe", next=None, rows=[])
            if len(body) <= RAW_KEEP_MAX:
                raws.append((ev["sha256"], body))
            else:
                ev["raw_not_kept"] = "larger than 2 MB"
        elif body and ev.get("status") == 200:
            try:
                parsed = parse_wp_rest(body) if src.get("mode") == "wp_rest_split" else parse_feed(body)
                ev.update(kind=parsed["kind"], next=parsed["next"], rows=parsed["rows"])
                ev["first_id"] = parsed["rows"][0]["id"] if parsed["rows"] else None
                ev["last_id"] = parsed["rows"][-1]["id"] if parsed["rows"] else None
                if len(body) <= RAW_KEEP_MAX:
                    raws.append((ev["sha256"], body))
            except (ET.ParseError, ValueError, TypeError) as e:
                ev["error"] = f"parse: {e}"[:300]
        elif not ev.get("error"):
            ev["error"] = f"HTTP {ev.get('status')}"
        pages.append(ev)
        if ev.get("error"):
            stopped = "page_error"
            break
        if not ev.get("next"):
            stopped = "no_next_link"
            break
        if boundary is None:
            boundary = iso(parse_time(ev["retrieved_at"]) - dt.timedelta(hours=lookback_hours))
        axis = src["axes"][0]
        if any((r.get(axis) or "9") < boundary for r in ev["rows"]):
            stopped = "lookback_reached"
            break
        url = urljoin(ev["final_url"], ev["next"])
        if allowed_feed_url(src["url"]) and not allowed_feed_url(url, source_hosts(src["url"])):
            ev["continuation_blocker"] = "continuation_leaves_authorized_feed_scope"
            ev["continuation_target"] = sanitized(url)
            stopped = "continuation_not_authorized"
            break
        time.sleep(1)
    if src.get("mode") == "revised_in_description":
        axes = revised_axes(pages, src["axes"])
    elif src.get("mode") == "naive_time_revised":
        axes = naive_time_axes(pages, src["axes"])
    elif src.get("mode") == "latest_change_rss":
        axes = latest_change_axes(pages, src["axes"])
    elif src.get("mode") == "csv_change_index":
        axes = slack_time_axes(pages, src["axes"], src.get("time_slack_hours", 0))
    elif src.get("mode") == "probe":
        axes = {a: {"axis": a, "head_retrieved_at": pages[0]["retrieved_at"] if pages else None, "oldest_proven": None,
                    "rows_in_chain": 0, "pages_in_chain": 0,
                    "blocker": (pages[0].get("error") if pages and pages[0].get("error") else "probe_only")}
                for a in src["axes"]}
    elif src.get("mode") in ("single_page_split", "wp_rest_split"):
        axes = split_axes(pages, src["axes"], src.get("seq_pattern"))
    else:
        axes = {a: axis_chain(pages, a) for a in src["axes"]}
    continuation_blocker = pages[-1].get("continuation_blocker") if pages else None
    if continuation_blocker:
        for result in axes.values():
            result["blocker"] = result["blocker"] or continuation_blocker
    return {"id": src["id"], "check": src["check"], "route": src["route"], "scope_note": src["scope_note"],
            "axes": axes, "pages": pages, "stopped_reason": stopped,
            "declared_end": bool(pages) and not pages[-1].get("error") and not pages[-1].get("next")}, raws


def main() -> int:
    cfg = json.loads((ROOT / "collector" / "sources.json").read_text())
    run = {"collector_version": COLLECTOR_VERSION, "run_started_at": utc_now(),
           "github_run_id": os.environ.get("GITHUB_RUN_ID"), "github_sha": os.environ.get("GITHUB_SHA"),
           "github_event_name": os.environ.get("GITHUB_EVENT_NAME"),
           "dispatch_trigger": dispatch_trigger(),
           "github_actor": os.environ.get("GITHUB_ACTOR"),
           "tick_requested_at": (read_tick().get("requested_at") if os.environ.get("GITHUB_EVENT_NAME") == "push" else None),
           "lookback_hours": cfg["lookback_hours"], "sources": []}
    raw_dir = ROOT / "raw"
    raw_dir.mkdir(exist_ok=True)
    for src in cfg["sources"]:
        if not src.get("enabled"):
            continue
        try:
            rec, raws = collect_source(src, cfg["lookback_hours"])
        except Exception as e:                    # one source can never stop the others
            err = f"collector_error: {type(e).__name__}: {e}"[:300]
            rec = {"id": src.get("id"), "check": src.get("check"), "route": src.get("route"),
                   "scope_note": src.get("scope_note"), "pages": [], "stopped_reason": "collector_error",
                   "axes": {a: {"axis": a, "head_retrieved_at": None, "oldest_proven": None, "rows_in_chain": 0,
                                "pages_in_chain": 0, "blocker": err} for a in src.get("axes", [])},
                   "declared_end": False}
            raws = []
        for sha, body in raws:
            f = raw_dir / f"{sha}.xml"
            if not f.exists():
                f.write_bytes(body)
        run["sources"].append(rec)
    run["run_finished_at"] = utc_now()
    out = ROOT / "receipts" / "latest.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(run, ensure_ascii=False, indent=1) + "\n")
    print(json.dumps({s["id"]: {a: (v["oldest_proven"], v["blocker"]) for a, v in s["axes"].items()} for s in run["sources"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
