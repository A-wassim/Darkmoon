"""Everything known about a ransomware group: YARA rules, ransom notes, IoCs, and activity figures.

The free API allows one request a minute per endpoint, so the worker collects groups one by one,
the ones people are looking at and the most active first. A key is much faster and adds notes and IoCs.
"""
import logging
import re
import time
from datetime import timedelta
from urllib.parse import quote, urlsplit

import httpx
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from ..db import now
from ..models import IoC, RansomFile, RansomGroup, RansomVictim
from ..security import get_setting
from .darkweb import EMAIL
from .ransomware import Api, _date, _pick, _plain, _rows, load_month, missing_months, parse_profile

log = logging.getLogger("cti.groups")
MAX_NOTES = 10
REFRESH = timedelta(days=7)

_IOC_PATTERNS = {
    "url": re.compile(r"https?://[^\s\"'<>)\]]+", re.I),
    "domain": re.compile(r"\b[a-z2-7]{56}\.onion\b", re.I),
    "email": EMAIL,
    "btc": re.compile(r"\b(?:bc1[a-z0-9]{25,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b"),
    "sha256": re.compile(r"\b[a-f0-9]{64}\b", re.I),
}
# Sample hashes that rule authors write in a rule's "meta" part: hash1 = "9f86d0..."
# The name must start that way: malpedia_hash, for one, is a version of the Malpedia catalogue and not malware.
_YARA_HASH = re.compile(r'^\s*(?:hash|md5|sha1|sha256|sample)\w*\s*=\s*"([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})"', re.I | re.M)
_HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256"}


def iocs_from_yara(text: str) -> set[tuple[str, str]]:
    return {(_HASH_KIND[len(h)], h.lower()) for h in _YARA_HASH.findall(text)}


# Notes tell victims to install Tor or a chat program. Blocking those sites would hurt the wrong people.
_HARMLESS = ("torproject.org", "tox.chat", "getsession.org", "simplex.chat", "signal.org", "bitcoin.org", "wikipedia.org", "coinbase.com",
             "binance.com", "kraken.com", "coinmama.com", "paxful.com", "localbitcoins.com", "qtox.github.io")
# Anyone can post here: only a link to something specific says anything.
_SHARED = ("x.com", "twitter.com", "facebook.com", "linkedin.com", "youtube.com", "google.com", "bing.com", "duckduckgo.com",
           "github.com", "t.me", "telegram.org", "mega.nz", "proton.me", "protonmail.com", "microsoft.com")


def _is_harmless(url: str) -> bool:
    try:
        u = urlsplit(url)
        host = (u.hostname or "").removeprefix("www.")
    except ValueError:
        return True

    def within(names):
        return any(host == n or host.endswith("." + n) for n in names)
    return within(_HARMLESS) or (within(_SHARED) and u.path in ("", "/") and not u.query)


def iocs_from_text(text: str) -> set[tuple[str, str]]:
    found = {(kind, m.group().rstrip(".,;")) for kind, pat in _IOC_PATTERNS.items() for m in pat.finditer(text)}
    return {(kind, value) for kind, value in found if kind != "url" or not _is_harmless(value)}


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


def _store_files(db: Session, group: str, kind: str, files: list[tuple[str, str]]) -> None:
    """Replaces the group's files of this kind, keeping the ids of those that stay."""
    known = {f.name: f for f in db.scalars(select(RansomFile).where(RansomFile.group_name == group, RansomFile.kind == kind))}
    fresh = {(name or "unnamed")[:200]: content for name, content in files if content.strip()}
    for name, content in fresh.items():
        f = known.get(name) or RansomFile(group_name=group, kind=kind, name=name)
        f.content, f.fetched_at = content, now()
        db.add(f)
    for name in known.keys() - fresh.keys():
        db.delete(known[name])


def fetch_group(db: Session, g: RansomGroup, api: Api) -> str:
    name = quote(g.name, safe="")
    found: dict[tuple[str, str], tuple[str, int]] = {}
    yara = api.get(f"/yara/{name}", missing_ok=True)
    if isinstance(yara, str):  # the free API answers with the rule file itself
        rules = [(f"{g.name}.yar", yara)]
    else:
        rules = [(_pick(y, "filename", "name"), _pick(y, "content", "rule")) for y in _rows(yara, "rules", "yara") if isinstance(y, dict)]
    _store_files(db, g.name, "yara", rules)
    for _, text in rules:
        found |= {pair: ("YARA rule", 70) for pair in iocs_from_yara(text)}
    notes = []
    if api.pro:
        detail = api.get(f"/groups/{name}", missing_ok=True)
        if isinstance(detail, dict):
            detail = detail.get("group") if isinstance(detail.get("group"), dict) else detail
            g.description = _plain(_pick(detail, "description")) or g.description
            g.first_seen = _date(_pick(detail, "firstseen")) or g.first_seen
            g.last_seen = _date(_pick(detail, "lastseen")) or g.last_seen
            g.profile = parse_profile(detail) or g.profile
        for n in _rows(api.get(f"/ransomnotes/{name}", missing_ok=True), "ransomnotes", "notes")[:MAX_NOTES]:
            note = _pick(n, "name", "filename", "note_name") if isinstance(n, dict) else str(n)
            body = api.get(f"/ransomnotes/{name}/{quote(note, safe='')}", missing_ok=True)
            if isinstance(body, dict):
                body = body.get("ransomnote") if isinstance(body.get("ransomnote"), dict) else body
                notes.append((note, _pick(body, "content")))
        _store_files(db, g.name, "note", notes)
        for _, text in notes:
            found |= {pair: ("Ransom note", 60) for pair in iocs_from_text(text)}
        found |= {pair: ("Ransomware.live", 80) for pair in _ioc_pairs(api.get(f"/iocs/{name}", missing_ok=True))}
    known = set()
    for i in db.scalars(select(IoC).where(IoC.group_name == g.name)).all():
        if i.source == "Ransom note" and api.pro and (i.type, i.value) not in found:
            db.delete(i)  # no longer in any note, or recognised as harmless since
        else:
            known.add((i.type, i.value))
    for (kind, value), (source, conf) in found.items():
        if (kind, value[:1000]) not in known:
            known.add((kind, value[:1000]))
            db.add(IoC(group_name=g.name, type=kind, value=value[:1000], source=source, confidence=conf))
    g.detail_at, g.detail_pro, g.wanted_at = now(), api.pro, None
    db.commit()
    return f"{len(rules)} YARA files, {len(notes)} notes, {len(found)} IoCs"


# --- background collection ---
_next_collect = 0.0


def _waiting(pro: bool):
    outdated = [RansomGroup.detail_at.is_(None), RansomGroup.detail_at < now() - REFRESH]
    if pro:
        outdated.append(~RansomGroup.detail_pro)
    return or_(*outdated)


def next_group(db: Session, pro: bool) -> RansomGroup | None:
    active = (select(RansomVictim.group_name, func.count().label("n")).where(RansomVictim.discovered > now() - timedelta(days=90))
              .group_by(RansomVictim.group_name).subquery())
    return db.scalar(select(RansomGroup).outerjoin(active, active.c.group_name == RansomGroup.name).where(_waiting(pro))
                     .order_by(RansomGroup.wanted_at.is_(None), RansomGroup.wanted_at, func.coalesce(active.c.n, 0).desc(), RansomGroup.name)
                     .limit(1))


def collect(db: Session) -> str | None:
    """Each round: one older month of victims and one group's details."""
    global _next_collect
    if time.monotonic() < _next_collect:
        return None
    key = get_setting(db, "ransomware_live_key")
    months, group, done = missing_months(db), next_group(db, bool(key)), []
    if not months and group is None:
        return None
    _next_collect = time.monotonic() + (20 if key else 65)
    try:
        with Api(key) as api:
            if months:
                y, m = months[0]
                done.append(f"{y}-{m:02}: {load_month(db, api, y, m)} victims, {len(months) - 1} older months to go")
            if group is not None:
                name = group.name
                try:
                    done.append(f"{name}: {fetch_group(db, group, api)}")
                except (RuntimeError, httpx.TransportError):  # bad key, rate limit or no connection: all groups are affected
                    raise
                except Exception as e:  # one broken group must not hold up all the others
                    db.rollback()
                    log.warning("group %s: %s", name, e)
                    group = db.get(RansomGroup, name)
                    group.detail_at, group.wanted_at = now() - REFRESH + timedelta(days=1), None
                    db.commit()
                    why = f"with HTTP {e.response.status_code}" if isinstance(e, httpx.HTTPStatusError) else f"({type(e).__name__})"
                    done.append(f"{name}: failed {why}, next try tomorrow")
                done.append(f"{db.scalar(select(func.count()).select_from(RansomGroup).where(_waiting(api.pro)))} groups to go")
    except Exception:
        _next_collect = time.monotonic() + 300
        raise
    return "; ".join(done)


# --- figures ---
def activity(db: Session, days: int, group: str = "") -> dict:
    """Counts for the last days, compared with the same length of time before that."""
    today = now().replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=days - 1)
    mine = [RansomVictim.group_name == group] if group else []

    def total(a, b=None):
        where = [RansomVictim.discovered >= a, *mine] + ([RansomVictim.discovered < b] if b else [])
        return db.scalar(select(func.count()).select_from(RansomVictim).where(*where))

    def top(col, n=10):
        rows = db.execute(select(col, func.count()).where(RansomVictim.discovered >= start, *mine).group_by(col)
                          .order_by(func.count().desc(), col)).all()
        return {"items": [{"name": k, "count": c} for k, c in rows if k][:n], "unknown": sum(c for k, c in rows if not k)}
    size = 1 if days <= 31 else 7
    buckets = -(-days // size)
    counts = [0] * buckets
    for d in db.scalars(select(RansomVictim.discovered).where(RansomVictim.discovered >= start, *mine)):
        counts[min(buckets - 1, (d - start).days // size)] += 1
    earlier = start - timedelta(days=days)
    loading = {f"{y}-{m:02}" for y, m in missing_months(db)}
    needed = {f"{d:%Y-%m}" for d in (earlier + timedelta(days=i) for i in range(2 * days))}
    covered = not (loading & needed) and days * 2 <= 330  # further back than the loaded year there is nothing to compare with
    return {"days": days, "total": total(start), "before": total(earlier, start) if covered else None,
            "loading": bool(loading & {f"{d:%Y-%m}" for d in (start + timedelta(days=i) for i in range(days))}),
            "groups": top(RansomVictim.group_name), "active_groups": db.scalar(select(func.count(RansomVictim.group_name.distinct()))
                                                                              .where(RansomVictim.discovered >= start, *mine)),
            "countries": top(RansomVictim.country), "industries": top(RansomVictim.industry),
            "series": [{"day": (start + timedelta(days=i * size)).date().isoformat(), "count": c} for i, c in enumerate(counts)],
            "step": size}
