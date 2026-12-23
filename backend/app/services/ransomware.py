"""Ransomware.live sync. Uses the Pro API when a key is set, otherwise the public v2 API."""
import hashlib
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import httpx
from bs4 import BeautifulSoup
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import config
from ..db import now
from ..models import Finding, Indicator, IoC, RansomGroup, RansomVictim, VictimNotice, VictimRule
from ..security import get_setting
from . import darkweb
from .alerts import Item, raise_alerts

PRO = "https://api-pro.ransomware.live"
FREE = "https://api.ransomware.live/v2"
MAX_NOTES = 10


class Api:
    def __init__(self, key: str):
        self.pro = bool(key)
        headers = {"User-Agent": config.USER_AGENT, **({"X-API-KEY": key} if key else {})}
        self.http = httpx.Client(base_url=PRO if key else FREE, headers=headers, timeout=60, follow_redirects=False)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.http.close()

    def get(self, path: str, missing_ok: bool = False, **params):
        r = self.http.get(path, params=params)
        if missing_ok and (r.status_code == 404 or r.is_redirect):  # the free API redirects unknown groups
            return None
        if r.status_code in (401, 403) and self.pro:
            raise RuntimeError("Ransomware.live rejected the API key")
        if r.status_code == 429:
            raise RuntimeError(f"Ransomware.live rate limit reached, retry after {r.headers.get('retry-after', '?')}s")
        r.raise_for_status()
        return r.text if r.headers.get("content-type", "").startswith("text/plain") else r.json()


def _rows(data, *keys: str) -> list:
    """The APIs answer with either a bare list or a list wrapped in an object."""
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for k in (*keys, "data", "results"):
            if isinstance(data.get(k), list):
                return data[k]
    return []


def _pick(d: dict, *keys: str) -> str:
    return next((str(d[k]).strip() for k in keys if d.get(k)), "")


def _date(text: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _plain(html: str) -> str:
    if "<" not in html and "&" not in html:
        return html.strip()
    return BeautifulSoup(re.sub(r"(?i)<br\s*/?>", "\n", html), "html.parser").get_text().strip()


def parse_victim(d: dict) -> dict | None:
    name, group = _pick(d, "victim", "post_title"), _pick(d, "group", "group_name").lower()
    if not name or not group:
        return None
    attacked = _date(_pick(d, "attackdate", "published"))
    industry = _pick(d, "activity", "sector", "industry")
    link = _pick(d, "permalink") or _pick(d, "url")
    return {
        "ext_key": hashlib.sha256(f"{name.lower()}@{group}".encode()).hexdigest(),
        "victim": name, "group_name": group[:120],
        "domain": _pick(d, "website", "domain")[:300], "country": _pick(d, "country")[:10],
        "industry": "" if industry.lower() == "not found" else industry[:120],
        "description": darkweb.mask_pii(_plain(_pick(d, "description")), ""),
        "attack_date": attacked, "discovered": _date(_pick(d, "discovered")) or attacked or now(),
        "leak_url": _pick(d, "claim_url", "post_url"),
        "permalink": link if link.startswith("https://www.ransomware.live/") else "",
    }


def store_victims(db: Session, rows: list[dict]) -> int:
    parsed = {v["ext_key"]: v for v in map(parse_victim, rows) if v}
    new = 0
    keys = list(parsed)
    for i in range(0, len(keys), 500):
        known = {v.ext_key: v for v in db.scalars(select(RansomVictim).where(RansomVictim.ext_key.in_(keys[i:i + 500])))}
        for k in keys[i:i + 500]:
            if k in known:
                for field, value in parsed[k].items():
                    if value and field != "discovered":
                        setattr(known[k], field, value)
            else:
                db.add(RansomVictim(**parsed[k]))
                new += 1
    db.commit()
    return new


def store_groups(db: Session, rows: list[dict]) -> None:
    span = {g: (a, b) for g, a, b in db.execute(select(
        RansomVictim.group_name, func.min(RansomVictim.discovered), func.max(RansomVictim.discovered))
        .group_by(RansomVictim.group_name))}
    known = {g.name: g for g in db.scalars(select(RansomGroup))}
    incoming = {_pick(r, "group", "name").lower()[:120]: r for r in rows}
    for name in (incoming.keys() | span.keys()) - {""}:
        r = incoming.get(name, {})
        g = known.get(name)
        if g is None:
            g = RansomGroup(name=name)
            db.add(g)
        g.altname = _pick(r, "altname")[:300] or g.altname or ""
        g.description = _plain(_pick(r, "description")) or g.description or ""
        if str(r.get("victims", "")).isdigit():
            g.victims_count = int(r["victims"])
        first, last = span.get(name, (None, None))
        first = _date(_pick(r, "firstseen", "added_date")) or first
        g.first_seen = min(filter(None, (g.first_seen, first)), default=None)
        g.last_seen = max(filter(None, (g.last_seen, last, _date(_pick(r, "lastseen")))), default=None)
    db.commit()


def notify_rules(db: Session) -> int:
    """Alerts people whose rules fit. Looks back a week, because country and industry are often filled in later."""
    rules: dict[int, list[VictimRule]] = {}
    for r in db.scalars(select(VictimRule)):
        rules.setdefault(r.user_id, []).append(r)
    recent = db.scalars(select(RansomVictim).where(RansomVictim.discovered >= now() - timedelta(days=7))
                        .order_by(RansomVictim.id)).all() if rules else []
    total = 0
    for user_id, mine in rules.items():
        told = set(db.scalars(select(VictimNotice.victim_id).where(VictimNotice.user_id == user_id)))
        # An indicator of theirs that found the same victim has already raised an alert.
        found = set(db.scalars(select(Finding.content_hash).join(Indicator).where(
            Indicator.user_id == user_id, Finding.source == darkweb.LEAK_INDEX)))
        items = []
        for v in recent:
            if v.id in told or not any(v.id > r.after_id and r.country in ("", v.country) and r.industry in ("", v.industry)
                                       and r.group_name in ("", v.group_name) for r in mine):
                continue
            db.add(VictimNotice(user_id=user_id, victim_id=v.id))
            if darkweb.fingerprint(darkweb.LEAK_INDEX, v.ext_key) not in found:
                about = ", ".join(x for x in (v.industry, v.country, v.domain) if x)
                items.append(Item(f"New ransomware victim: {v.victim}", f"Listed by {v.group_name}. {about}".strip(), "medium",
                                  f"#/victims/{v.id}"))
        raise_alerts(db, user_id, "victim", items, "new ransomware victims", "#/victims?days=7")
        total += len(items)
        db.commit()
    return total


def run(db: Session) -> str:
    first = db.scalar(select(func.count()).select_from(RansomVictim)) == 0
    today = now()
    months = [(today.year, today.month)]
    if first or today.day <= 2:
        prev = today.replace(day=1) - timedelta(days=1)
        months.append((prev.year, prev.month))
    with Api(get_setting(db, "ransomware_live_key")) as api:
        new = 0
        if api.pro:
            for y, m in months:
                new += store_victims(db, _rows(api.get("/victims/", year=y, month=f"{m:02}"), "victims"))
        else:
            if first:
                for y, m in months:
                    new += store_victims(db, _rows(api.get(f"/victims/{y}/{m:02}", missing_ok=True), "victims"))
            new += store_victims(db, _rows(api.get("/recentvictims"), "victims"))
        store_groups(db, _rows(api.get("/groups"), "groups"))
    hits = darkweb.scan_index_for_all(db)
    told = notify_rules(db)
    return f"{new} new victims, {hits} matched an indicator, {told} matched a victim alert ({'Pro' if api.pro else 'free'} API)"


# --- group detail, fetched when someone opens the group ---
_IOC_PATTERNS = {
    "url": re.compile(r"https?://[^\s\"'<>)\]]+", re.I),
    "domain": re.compile(r"\b[a-z2-7]{56}\.onion\b", re.I),
    "email": re.compile(r"[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+"),
    "btc": re.compile(r"\b(?:bc1[a-z0-9]{25,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
}


def iocs_from_text(text: str) -> set[tuple[str, str]]:
    return {(kind, m.group().rstrip(".,;")) for kind, pat in _IOC_PATTERNS.items() for m in pat.finditer(text)}


def _ioc_pairs(data) -> set[tuple[str, str]]:
    """{'iocs': {'md5': [...], 'ip': [...]}}, with or without the wrapper."""
    if isinstance(data, dict):
        data = data.get("iocs", data)
    out = set()
    if isinstance(data, dict):
        for kind, values in data.items():
            for v in values if isinstance(values, list) else []:
                v = _pick(v, "value", "ioc", "indicator") if isinstance(v, dict) else str(v)
                if v:
                    out.add((kind.lower()[:20], v[:1000]))
    return out


def refresh_group(db: Session, g: RansomGroup) -> None:
    name = quote(g.name, safe="")
    found: dict[tuple[str, str], tuple[str, int]] = {}
    with Api(get_setting(db, "ransomware_live_key")) as api:
        yara = api.get(f"/yara/{name}", missing_ok=True)
        if isinstance(yara, str):  # the free API answers with the rule file itself
            yara = [{"filename": f"{g.name}.yar", "content": yara}]
        yara = _rows(yara, "rules", "yara")
        g.yara = [{"filename": _pick(y, "filename", "name"), "content": _pick(y, "content", "rule")}
                  for y in yara if isinstance(y, dict)]
        if api.pro:
            detail = api.get(f"/groups/{name}", missing_ok=True)
            if isinstance(detail, dict):
                detail = detail.get("group") if isinstance(detail.get("group"), dict) else detail
                g.description = _plain(_pick(detail, "description")) or g.description
                g.first_seen = _date(_pick(detail, "firstseen")) or g.first_seen
                g.last_seen = _date(_pick(detail, "lastseen")) or g.last_seen
            notes = []
            listing = _rows(api.get(f"/ransomnotes/{name}", missing_ok=True), "ransomnotes", "notes")
            for n in listing[:MAX_NOTES]:
                note = _pick(n, "name", "filename", "note_name") if isinstance(n, dict) else str(n)
                body = api.get(f"/ransomnotes/{name}/{quote(note, safe='')}", missing_ok=True)
                if isinstance(body, dict):
                    body = body.get("ransomnote") if isinstance(body.get("ransomnote"), dict) else body
                    notes.append({"name": note, "content": _pick(body, "content")})
            g.notes = notes
            for n in notes:
                found |= {pair: ("Ransom note", 60) for pair in iocs_from_text(n["content"])}
            found |= {pair: ("Ransomware.live", 80) for pair in _ioc_pairs(api.get(f"/iocs/{name}", missing_ok=True))}
    known = {(t, v) for t, v in db.execute(select(IoC.type, IoC.value).where(IoC.group_name == g.name))}
    for (kind, value), (source, conf) in found.items():
        if (kind, value[:1000]) not in known:
            db.add(IoC(group_name=g.name, type=kind, value=value[:1000], source=source, confidence=conf))
    g.detail_at = now()
    db.commit()
