"""Checks indicators against breach data, the leak-site index and pages an admin chose to watch."""
import hashlib
import ipaddress
import logging
import re
import socket
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import quote, urljoin, urlsplit
from urllib.robotparser import RobotFileParser

import httpx
from bs4 import BeautifulSoup
from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from .. import config
from ..db import now
from ..models import Alert, Finding, Indicator, RansomVictim, WatchedPage
from ..security import get_setting, redact
from .alerts import Item, raise_alerts

log = logging.getLogger("cti.darkweb")
INTERVALS = {"hourly": timedelta(hours=1), "daily": timedelta(days=1), "weekly": timedelta(days=7)}
MAX_BYTES = 2_000_000
MAX_HITS_PER_PAGE = 20
LEAK_INDEX = "Ransomware leak sites"


@dataclass
class Hit:
    source: str
    url: str
    title: str
    snippet: str
    confidence: int
    severity: str
    key: str  # what makes this hit the same hit next time


# --- text matching ---
# The lengths are limited on purpose: without limits a long text can keep this busy for minutes.
EMAIL = re.compile(r"[\w.+\-]{1,64}@[\w\-]{1,63}(?:\.[\w\-]{1,63}){1,8}")
_LONG_NUMBER = re.compile(r"\b\d(?:[ \-]?\d){8,18}\b")  # SSNs, cards, phone numbers


def pattern(kind: str, value: str) -> re.Pattern:
    v = re.escape(value)
    if kind == "domain":  # also sub.domain and user@domain, but not notdomain or domain.evil
        return re.compile(rf"(?<![\w\-]){v}(?![\w\-]|\.\w)", re.I)
    if kind == "email":
        return re.compile(rf"(?<![\w.+\-]){v}(?![\w\-]|\.\w)", re.I)
    return re.compile(rf"(?<!\w){v}(?!\w)", re.I)


def mask_pii(text: str, keep: str) -> str:
    """Hide other people's emails and long numbers. Runs before storage, so they are never saved."""
    def email(m):
        s = m.group()
        if s.lower() == keep.lower():
            return s
        local, domain = s.split("@", 1)
        return f"{local[0]}***@{domain}"
    return _LONG_NUMBER.sub(lambda m: m.group() if m.group() == keep else "[number hidden]", EMAIL.sub(email, text))


def snippet(text: str, m: re.Match, keep: str, width: int = 160) -> str:
    a, b = max(0, m.start() - width), min(len(text), m.end() + width)
    cut = " ".join(text[a:b].split())
    return ("…" if a else "") + mask_pii(cut, keep) + ("…" if b < len(text) else "")


# --- fetching watched pages ---
class FetchError(Exception):
    pass


def is_onion(url: str) -> bool:
    return (urlsplit(url).hostname or "").endswith(".onion")


_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def check_url(url: str) -> None:
    """Refuse anything that is not a public web address (SSRF guard)."""
    u = urlsplit(url)
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        raise FetchError("Only plain http(s) URLs are allowed")
    if is_onion(url):
        return
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or 443, type=socket.SOCK_STREAM)
    except (OSError, ValueError, UnicodeError) as e:
        raise FetchError(f"Cannot resolve {u.hostname}") from e
    for info in infos:
        _check_ip(info[4][0])


def _check_ip(ip: str) -> None:
    addr = ipaddress.ip_address(ip.split("%")[0])
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if addr.version == 6 and (addr in _NAT64 or int(addr) < 2**32):  # forms that carry an IPv4 address inside
        addr = ipaddress.ip_address(int(addr) & 0xFFFFFFFF)
    if not addr.is_global or addr.is_multicast:
        raise FetchError("Address is not public")


def _get(url: str) -> tuple[int, str, bytes]:
    onion = is_onion(url)
    for _ in range(4):
        check_url(url)
        if is_onion(url) != onion:
            raise FetchError("Redirect between Tor and the clear web refused")
        with httpx.Client(proxy=config.TOR_PROXY if onion else None, trust_env=False, timeout=60 if onion else 20,
                          headers={"User-Agent": config.USER_AGENT}) as http, http.stream("GET", url) as r:
            if not onion:
                # Check the address really connected to: DNS may have changed since check_url.
                _check_ip(r.extensions["network_stream"].get_extra_info("server_addr")[0])
            if r.is_redirect:
                url = urljoin(url, r.headers["location"])
                continue
            body, deadline = b"", time.monotonic() + (180 if onion else 60)
            for chunk in r.iter_bytes():
                body += chunk
                if time.monotonic() > deadline:
                    raise FetchError("The page took too long to load")
                if len(body) > MAX_BYTES:
                    break
            return r.status_code, r.headers.get("content-type", ""), body[:MAX_BYTES]
    raise FetchError("Too many redirects")


def _robots_allow(url: str) -> bool:
    status, _, body = _get(urljoin(url, "/robots.txt"))
    if status in (401, 403) or status >= 500:
        return False
    if status >= 400:
        return True
    rp = RobotFileParser()
    rp.parse(body.decode("utf-8", "replace").splitlines())
    return rp.can_fetch(config.USER_AGENT, url)


def fetch_text(url: str) -> tuple[str, str]:
    """(title, visible text, one line per page element). Static fetch only: no scripts, no downloads."""
    try:
        if not _robots_allow(url):
            raise FetchError("robots.txt does not allow fetching this page")
        status, ctype, body = _get(url)
    except httpx.HTTPError as e:
        hint = " (is Tor running?)" if is_onion(url) else ""
        raise FetchError(f"{type(e).__name__}{hint}: {e}") from e
    if status != 200:
        raise FetchError(f"HTTP {status}")
    if not ctype.startswith(("text/", "application/xml", "application/rss", "application/atom", "application/json")):
        raise FetchError(f"Not a text page ({ctype or 'no content type'})")
    text = body.decode("utf-8", "replace").replace("\0", "")
    if "html" not in ctype:
        return "", text
    soup = BeautifulSoup(text, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    for tag in soup(["script", "style", "noscript", "template"]):
        tag.decompose()
    return title[:300], soup.get_text("\n", strip=True)


# --- connectors ---
def scan_page(ind: Indicator, page: WatchedPage, title: str, text: str) -> Iterable[Hit]:
    if ind.type == "group":
        return
    count = 0
    for m in pattern(ind.type, ind.value).finditer(text):
        start = text.rfind("\n", 0, m.start()) + 1
        end = text.find("\n", m.end())
        line = text[start:end if end != -1 else len(text)][:500]
        # Digits are dropped so counters and timestamps do not turn an old hit into a new one.
        yield Hit(f"Page: {page.name}"[:60], page.url, title or page.name, snippet(text, m, ind.value), 60,
                  "high" if ind.type == "email" else "medium", page.url + re.sub(r"\d+", "", line).lower())
        count += 1
        if count >= MAX_HITS_PER_PAGE:
            return


def scan_leak_index(db: Session, ind: Indicator) -> Iterable[Hit]:
    """Ransomware leak-site posts already collected by the ransomware module."""
    if ind.type == "group":
        rows = db.scalars(select(RansomVictim).where(RansomVictim.group_name == ind.value.lower()))
    else:
        cols = (RansomVictim.victim, RansomVictim.domain, RansomVictim.description)
        rows = db.scalars(select(RansomVictim).where(
            or_(*(func.lower(c).contains(ind.value.lower(), autoescape=True) for c in cols))))
    pat = pattern(ind.type, ind.value)
    for v in rows:
        title = f"{v.victim} listed by {v.group_name}"
        if ind.type == "group":
            conf, text = 90, mask_pii(v.description[:300], "")
        elif pat.search(v.domain) or pat.search(v.victim):
            conf, text = 90 if pat.search(v.domain) else 75, mask_pii(v.description[:300], ind.value)
        elif m := pat.search(v.description):
            conf, text = 60, snippet(v.description, m, ind.value)
        else:
            continue
        yield Hit(LEAK_INDEX, v.permalink, title, text, conf,
                  "medium" if ind.type == "group" else "critical" if conf == 90 else "high", v.ext_key)


_last_hibp = 0.0


def scan_hibp(ind: Indicator, key: str, http: httpx.Client) -> Iterable[Hit]:
    """Have I Been Pwned. Email lookups need a paid key; 'was this site breached' is free."""
    global _last_hibp
    base = "https://haveibeenpwned.com/api/v3"
    if ind.type == "email" and key:
        time.sleep(max(0.0, 6.5 - (time.monotonic() - _last_hibp)))  # entry plan: 10 requests a minute
        r = http.get(f"{base}/breachedaccount/{quote(ind.value, safe='')}?truncateResponse=false",
                     headers={"hibp-api-key": key})
        _last_hibp = time.monotonic()
        if r.status_code == 404:
            return
        if r.status_code == 401:
            raise FetchError("Have I Been Pwned rejected the API key")
    elif ind.type == "domain":
        r = http.get(f"{base}/breaches", params={"Domain": ind.value})
    else:
        return
    r.raise_for_status()
    for b in r.json():
        about = BeautifulSoup(b.get("Description", ""), "html.parser").get_text()
        classes = ", ".join(b.get("DataClasses", []))
        sev = "critical" if "Passwords" in b.get("DataClasses", []) else "high"
        yield Hit("Have I Been Pwned", f"https://haveibeenpwned.com/Breach/{b['Name']}",
                  f"{b['Title']} breach ({b['BreachDate']})", f"Exposed: {classes}. {about}"[:600],
                  95 if b.get("IsVerified") else 60, sev, b["Name"])


# --- recording ---
def fingerprint(source: str, key: str) -> str:
    return hashlib.sha256(f"{source}|{key}".encode()).hexdigest()


def record(db: Session, ind: Indicator, hits: Iterable[Hit]) -> int:
    known = set(db.scalars(select(Finding.content_hash).where(Finding.indicator_id == ind.id)))
    items = []
    for h in hits:
        digest = fingerprint(h.source, h.key)
        if digest in known:
            continue
        known.add(digest)
        sev = h.severity if ind.severity == "auto" else ind.severity
        f = Finding(indicator_id=ind.id, source=h.source, url=h.url, title=h.title, snippet=h.snippet,
                    content_hash=digest, confidence=h.confidence, severity=sev)
        db.add(f)
        db.flush()
        items.append(Item(f"{ind.value}: {h.title}", f"Source: {h.source} (confidence {h.confidence})\n{h.snippet}",
                          sev, f"#/findings/{f.id}"))
    raise_alerts(db, ind.user_id, "finding", items, f"new findings for {ind.value}", f"#/findings?indicator={ind.id}")
    return len(items)


def scan_index_for_all(db: Session) -> int:
    """Run straight after new victims arrive, so nobody waits for their indicator's schedule."""
    total = 0
    for ind in db.scalars(select(Indicator).where(Indicator.active)).all():
        total += record(db, ind, scan_leak_index(db, ind))
        db.commit()
    return total


def run_due(db: Session) -> str | None:
    """Check every indicator that is due. Watched pages are fetched once and shared between them."""
    due = db.scalars(select(Indicator).where(Indicator.active, Indicator.next_run <= now())).all()
    if not due:
        return None
    pages = []
    for p in db.scalars(select(WatchedPage).where(WatchedPage.active)).all():
        try:
            pages.append((p, *fetch_text(p.url)))
            p.last_error = ""
        except Exception as e:
            log.warning("watched page %s: %s", p.id, e)
            p.last_error = str(e)[:500]
        p.last_checked = now()
        db.commit()
    key, total = get_setting(db, "hibp_key"), 0
    with httpx.Client(timeout=30, headers={"User-Agent": config.USER_AGENT}) as http:
        for ind in due:
            errors = []
            connectors = [lambda: scan_leak_index(db, ind), lambda: scan_hibp(ind, key, http)]
            connectors += [lambda pg=pg: scan_page(ind, *pg) for pg in pages]
            for connector in connectors:
                try:
                    total += record(db, ind, connector())
                    db.commit()
                except Exception as e:
                    db.rollback()
                    log.warning("indicator %s: %s", ind.id, type(e).__name__)
                    errors.append(redact(db, str(e))[:200])
            ind.last_error = "; ".join(errors)
            ind.last_checked = now()
            ind.next_run = now() + INTERVALS[ind.schedule]
            db.commit()
    return f"{len(due)} indicators checked, {total} new findings"


def purge(db: Session) -> str:
    """Wipe the content of old findings. The hash row stays so the same hit is not reported again."""
    days = int(get_setting(db, "retention_days"))
    old = db.scalars(select(Finding).where(Finding.seen_at < now() - timedelta(days=days), ~Finding.locked,
                                           Finding.status != "expired", Finding.snippet + Finding.title != "")).all()
    for f in old:
        f.url = f.title = f.snippet = ""
        if f.status in ("new", "reviewed"):
            f.status = "expired"
    # Alerts that only existed to be emailed are of no use once that is settled.
    db.execute(delete(Alert).where(~Alert.in_app, Alert.email_status != "pending", Alert.created_at < now() - timedelta(days=days)))
    db.commit()
    return f"{len(old)} findings purged"
