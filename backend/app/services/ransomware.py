"""Ransomware.live sync. Uses the Pro API when a key is set, otherwise the public v2 API."""
import hashlib
import json
import re
from datetime import datetime, timedelta, timezone

import httpx
from bs4 import BeautifulSoup
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import config
from ..db import now
from ..models import Finding, Indicator, RansomGroup, RansomVictim, Setting, VictimNotice, VictimRule
from ..security import get_setting
from . import darkweb
from .alerts import Item, raise_alerts

PRO = "https://api-pro.ransomware.live"
FREE = "https://api.ransomware.live/v2"
MIN_INTERVAL = timedelta(minutes=30)  # its terms: data is cached that long, do not ask more often
HISTORY_MONTHS = 13  # a full year back always touches 13 calendar months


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
        if missing_ok and (r.status_code in (400, 404) or r.is_redirect):  # 400: it does not accept some of its own group names
            return None
        if r.status_code in (401, 403) and self.pro:
            raise RuntimeError("Ransomware.live rejected the API key")
        if r.status_code == 429:
            raise RuntimeError(f"Ransomware.live rate limit reached, retry after {r.headers.get('retry-after', '?')}s")
        r.raise_for_status()
        return r.text.replace("\0", "") if r.headers.get("content-type", "").startswith("text/plain") else r.json()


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
    # NUL characters come from UTF-16 texts read as UTF-8. PostgreSQL does not store them.
    return next((str(d[k]).replace("\0", "").strip() for k in keys if d.get(k)), "")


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


_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _tidy(text: str) -> str:
    """Technique texts copied from MITRE contain [links](https://...) and (Citation: ...) marks."""
    return re.sub(r"\(Citation: [^)(]{0,300}\)", "", re.sub(r"\[([^\]\[]{1,300})\]\(https?://[^)(]{0,500}\)", r"\1", _plain(text))).strip()


def parse_profile(d: dict) -> dict:
    """What is known about how a group works. Every part is optional in the source."""
    def dicts(value):
        return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []
    sites = [{"url": _pick(x, "slug", "fqdn", "url"), "title": _pick(x, "title")[:200], "kind": _pick(x, "type"),
              "up": bool(x.get("available"))} for x in dicts(d.get("locations"))]
    tactics = [{"name": _pick(t, "tactic_name"), "techniques": [
        {"id": _pick(x, "technique_id"), "name": _pick(x, "technique_name"), "details": _tidy(_pick(x, "technique_details"))[:500]}
        for x in dicts(t.get("techniques"))]} for t in dicts(d.get("ttps"))]
    tools: dict[str, list[str]] = {}
    for block in dicts(d.get("tools")) or dicts([d.get("tools")]):
        for kind, names in block.items():
            if isinstance(names, list) and names:
                tools[re.sub(r"(?<=[a-z])(?=[A-Z])", " ", kind)] = [str(n) for n in names]
    cves = sorted({m.upper() for m in _CVE.findall(json.dumps([d.get("vulnerabilities"), d.get("ttps"), d.get("description")]))}, reverse=True)
    return {k: v for k, v in (("sites", sites), ("tactics", tactics), ("tools", tools), ("cves", cves)) if v}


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
        g.profile = parse_profile(r) or g.profile or {}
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


# --- victims, month by month ---
def _month_key(y: int, m: int) -> str:
    return f"ransom_month_{y}-{m:02}"


def _months(today: datetime, count: int = HISTORY_MONTHS) -> list[tuple[int, int]]:
    n = today.year * 12 + today.month - 1
    return [((n - i) // 12, (n - i) % 12 + 1) for i in range(count)]


def missing_months(db: Session) -> list[tuple[int, int]]:
    done = set(db.scalars(select(Setting.key).where(Setting.key.startswith("ransom_month_"))))
    return [ym for ym in _months(now()) if _month_key(*ym) not in done]


def load_month(db: Session, api: Api, y: int, m: int) -> int:
    data = api.get("/victims/", year=y, month=f"{m:02}") if api.pro else api.get(f"/victims/{y}/{m:02}", missing_ok=True)
    new = store_victims(db, _rows(data, "victims"))
    db.merge(Setting(key=_month_key(y, m), value=now().isoformat()))
    db.commit()
    return new


def _forget_months_since(db: Session, last: datetime | None) -> None:
    """The latest-victims list covers about a day. After a longer break, load the months in between again."""
    if last and now() - last > timedelta(hours=20):
        for y, m in _months(now()):
            if (y, m) >= (last.year, last.month) and (row := db.get(Setting, _month_key(y, m))):
                db.delete(row)
        db.commit()


def run(db: Session) -> str:
    """Hourly: what is new. Older months are added in the background by groups.collect."""
    row = db.get(Setting, "ransom_last_ok")
    last = datetime.fromisoformat(row.value) if row else None
    if last and now() - last < MIN_INTERVAL:
        return "Already up to date: Ransomware.live has new data every 30 minutes at most"
    _forget_months_since(db, last)
    with Api(get_setting(db, "ransomware_live_key")) as api:
        if api.pro:
            new = sum(load_month(db, api, y, m) for y, m in _months(now(), 2 if now().day <= 2 else 1))
        else:
            new = store_victims(db, _rows(api.get("/recentvictims"), "victims"))
        store_groups(db, _rows(api.get("/groups"), "groups"))
    db.merge(Setting(key="ransom_last_ok", value=now().isoformat()))
    db.commit()
    hits = darkweb.scan_index_for_all(db)
    told = notify_rules(db)
    return f"{new} new victims, {hits} matched an indicator, {told} matched a victim alert ({'Pro' if api.pro else 'free'} API)"
