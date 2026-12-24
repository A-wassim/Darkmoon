"""NVD / EPSS / KEV ingestion. Matching to products is in matching.py."""
import csv
import gzip
import io
import logging
import re
import tempfile
from datetime import datetime, timedelta, timezone
from urllib.parse import unquote

import httpx
import ijson
from sqlalchemy import delete, insert, select, update
from sqlalchemy.orm import Session

from .. import config
from ..db import now
from ..models import CVE, CpeRange, Product, Setting
from .versions import parse_user_version

log = logging.getLogger("cti.cve")

NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API = "https://api.first.org/data/v1/epss"
OSV_API = "https://api.osv.dev/v1/query"
BATCH = 500
MAX_BROKEN = 100  # in one file
# Raise this when parse_cve changes: stored CVEs are then read again on the next run.
PARSER = "2"

PLATFORMS = {"windows": "Windows", "linux": "Linux", "macos": "macOS", "android": "Android", "ios": "iPhone or iPad"}


# --- parsing ---
def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9._+\-]+", "_", text.strip().lower()).strip("_")


def split_cpe(cpe: str) -> dict | None:
    parts = [re.sub(r"\\(.)", r"\1", p) for p in re.split(r"(?<!\\):", cpe.strip())]
    if len(parts) < 5 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    parts += ["*"] * (13 - len(parts))
    return {"part": parts[2], "vendor": parts[3].lower(), "product": parts[4].lower(), "version": parts[5],
            "update": parts[6].lower(), "target": parts[10].lower()}


def platform_of(vendor: str, product: str) -> str:
    """The platform a CPE stands for, or vendor/product when it is not a common one."""
    if vendor == "microsoft" and product.startswith("windows"):
        return "windows"
    if vendor == "apple" and product in ("macos", "mac_os_x", "mac_os"):
        return "macos"
    if vendor == "apple" and product in ("iphone_os", "ipados", "ipad_os", "ios"):
        return "ios"
    if vendor == "google" and product == "android":
        return "android"
    if product == "linux_kernel" or (vendor, product) in (
            ("debian", "debian_linux"), ("canonical", "ubuntu_linux"), ("redhat", "enterprise_linux"), ("fedoraproject", "fedora")):
        return "linux"
    return f"{vendor}/{product}"


_TARGETS = {"windows": "windows", "linux": "linux", "macos": "macos", "mac_os": "macos", "mac_os_x": "macos",
            "android": "android", "iphone_os": "ios", "ipados": "ios", "ios": "ios"}


def _time(text: str) -> datetime:
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _score(metrics: dict) -> tuple[float | None, str, str]:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        rows = metrics.get(key)
        if rows:
            m = next((r for r in rows if r.get("type") == "Primary"), rows[0])
            data = m["cvssData"]
            sev = data.get("baseSeverity") or m.get("baseSeverity") or ""
            return float(data["baseScore"]), sev.lower(), data.get("vectorString", "")
    return None, "", ""


def _row(vendor, product, version="*", update_="*", start_incl=None, start_excl=None, end_incl=None, end_excl=None,
         needs=""):
    clip = lambda s: s[:200] if s else None  # noqa: E731
    return {"vendor": vendor[:200], "product": product[:300], "version": version[:200], "update": update_[:200],
            "start_incl": clip(start_incl), "start_excl": clip(start_excl),
            "end_incl": clip(end_incl), "end_excl": clip(end_excl), "needs": needs}


def _needs(conf: dict) -> str:
    """Platforms that must be present as well ("Chrome AND Android"). Hardware is left out: firmware implies it."""
    nodes = conf.get("nodes", [])
    if conf.get("operator") != "AND" and not any(n.get("operator") == "AND" for n in nodes):
        return ""
    names = set()
    for n in nodes:
        for m in n.get("cpeMatch", []):
            c = split_cpe(m["criteria"]) if not m.get("vulnerable") else None
            if c and c["part"] != "h":
                names.add(platform_of(c["vendor"], c["product"]))
    kept = ""
    for name in sorted(names, key=lambda x: (x not in PLATFORMS, x)):
        if len(kept) + len(name) < 299:
            kept += ("," if kept else "") + name
    return kept


def _ranges_from_configurations(cve: dict) -> list[dict]:
    out = []
    for conf in cve.get("configurations", []):
        needs = _needs(conf)
        for node in conf.get("nodes", []):
            for m in node.get("cpeMatch", []):
                c = split_cpe(m["criteria"]) if m.get("vulnerable") else None
                if c:
                    out.append(_row(c["vendor"], c["product"], c["version"], c["update"],
                                    m.get("versionStartIncluding"), m.get("versionStartExcluding"),
                                    m.get("versionEndIncluding"), m.get("versionEndExcluding"),
                                    needs or _TARGETS.get(c["target"], "")))
    return out


_NO_VERSION = {"", "n/a", "unspecified", "unknown", "*", "all", "all versions", "-"}
_COMMIT = re.compile(r"[0-9a-f]{12,64}")
_BOUND = re.compile(r"(<=|>=|<|>|=)\s*([^\s,]+)")


def _ranges_from_affected(cve: dict) -> list[dict]:
    """The reporter's own affected list. NVD leaves many recent CVEs without CPEs, so this fills the gap."""
    out = []
    for block in cve.get("affected", []):
        for a in block.get("affectedData", []):
            vendor, product = slug(a.get("vendor") or ""), slug(a.get("product") or "")
            if product in {"", "n_a"}:
                continue
            versions = a.get("versions") or []
            if not versions and a.get("defaultStatus") == "affected":
                out.append(_row(vendor, product))
            for v in versions:
                if v.get("status") != "affected" or v.get("versionType") == "original_commit_for_fix":
                    continue
                if any(_COMMIT.fullmatch(str(v.get(k) or "")) for k in ("version", "lessThan", "lessThanOrEqual")):
                    continue  # source code commits, which cannot be compared with a version number
                text = str(v.get("version") or "").strip()
                bounds = _BOUND.findall(text)
                if bounds:  # GitHub style: ">= 1.0, < 1.2.3"
                    names = {"<": "end_excl", "<=": "end_incl", ">": "start_excl", ">=": "start_incl"}
                    kw = {names[op]: ver for op, ver in bounds if op in names}
                    exact = next((ver for op, ver in bounds if op == "="), "*")
                    out.append(_row(vendor, product, exact, **kw))
                    continue
                start = None if text.lower() in _NO_VERSION else text
                upper = {k: x for k, x in (("end_excl", v.get("lessThan")), ("end_incl", v.get("lessThanOrEqual")))
                         if x and x != "*"}
                if upper or v.get("lessThan") or v.get("lessThanOrEqual"):
                    out.append(_row(vendor, product, start_incl=start, **upper))
                else:
                    out.append(_row(vendor, product, start or "*"))
    return out


def parse_cve(item: dict) -> tuple[dict, list[dict]] | None:
    """One NVD 2.0 record -> (CVE columns, CPE rows). None for rejected CVEs."""
    c = item["cve"]
    if c.get("vulnStatus") == "Rejected":
        return None
    score, severity, vector = _score(c.get("metrics", {}))
    ranges = _ranges_from_configurations(c) or _ranges_from_affected(c)
    unique = list({tuple(r.values()): r for r in ranges}.values())
    row = {
        "id": c["id"],
        "summary": next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), ""),
        "cvss": score, "severity": severity, "vector": vector[:300],
        "published": _time(c["published"]), "modified": _time(c["lastModified"]),
        "references": list(dict.fromkeys(r["url"] for r in c.get("references", [])))[:30],
    }
    return row, unique


# --- ingestion ---
def _store(db: Session, batch: list[tuple[dict, list[dict]]], force: bool = False) -> int:
    known = dict(db.execute(select(CVE.id, CVE.modified).where(CVE.id.in_([r["id"] for r, _ in batch]))).all())
    fresh = [(r, c) for r, c in batch if force or known.get(r["id"]) != r["modified"]]
    new = [r for r, _ in fresh if r["id"] not in known]
    old = [r for r, _ in fresh if r["id"] in known]
    if old:
        db.execute(delete(CpeRange).where(CpeRange.cve_id.in_([r["id"] for r in old])))
        db.execute(update(CVE), old)
    if new:
        db.execute(insert(CVE), new)
    cpes = [{"cve_id": r["id"], **c} for r, cs in fresh for c in cs]
    if cpes:
        db.execute(insert(CpeRange), cpes)
    db.commit()
    return len(fresh)


def load_feed(db: Session, stream, force: bool = False) -> int:
    """Stream a (gunzipped) NVD feed. A yearly file is far too big to json.load."""
    changed, batch, rejected, broken = 0, {}, [], 0
    for item in ijson.items(stream, "vulnerabilities.item", use_float=True):
        try:
            parsed = parse_cve(item)
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            broken += 1
            log.warning("skipped an unreadable CVE record: %s %s", type(e).__name__, e)
            if broken > MAX_BROKEN:
                raise RuntimeError("Too many unreadable CVE records. NVD may have changed its format") from e
            continue
        if parsed is None:
            rejected.append(item["cve"]["id"])
        else:
            batch[parsed[0]["id"]] = parsed
        if len(batch) >= BATCH:
            changed += _store(db, list(batch.values()), force)
            batch = {}
    if batch:
        changed += _store(db, list(batch.values()), force)
    for i in range(0, len(rejected), BATCH):
        db.execute(delete(CVE).where(CVE.id.in_(rejected[i:i + BATCH])))
    db.commit()
    return changed


def _download(http: httpx.Client, url: str):
    tmp = tempfile.TemporaryFile()
    with http.stream("GET", url) as r:
        r.raise_for_status()
        for chunk in r.iter_raw():
            tmp.write(chunk)
    tmp.seek(0)
    return tmp


def _mark(db: Session, key: str) -> datetime | None:
    """When this feed was last loaded with the current parser."""
    row = db.get(Setting, key)
    parser, _, at = row.value.partition("|") if row else ("", "", "")
    return datetime.fromisoformat(at) if parser == PARSER else None


def ingest_nvd(db: Session, http: httpx.Client) -> int:
    """Yearly feeds once, then the 'modified' feed, which covers the last 8 days."""
    last = _mark(db, "nvd_modified_at")
    stale = last is None or now() - last > timedelta(days=7)
    changed = 0

    def load(name, key, force):
        started = now()
        with _download(http, NVD.format(name)) as f, gzip.open(f) as feed:
            n = load_feed(db, feed, force)
        db.merge(Setting(key=key, value=f"{PARSER}|{started.isoformat()}"))
        db.commit()
        return n
    for year in config.nvd_years():
        done = _mark(db, f"nvd_year_{year}")
        if stale or done is None:
            log.info("loading NVD %s", year)
            changed += load(year, f"nvd_year_{year}", done is None)
    return changed + load("modified", "nvd_modified_at", last is None)


def _bulk_update(db: Session, rows: list[dict]) -> None:
    for i in range(0, len(rows), 5000):
        db.execute(update(CVE), rows[i:i + 5000])
        db.commit()


def apply_epss(db: Session, text: io.TextIOBase) -> int:
    current = dict(db.execute(select(CVE.id, CVE.epss)).all())
    rows = csv.DictReader(line for line in text if not line.startswith("#"))
    changed = [{"id": r["cve"], "epss": float(r["epss"])} for r in rows
               if r["cve"] in current and current[r["cve"]] != float(r["epss"])]
    _bulk_update(db, changed)
    return len(changed)


def apply_kev(db: Session, ids: set[str]) -> int:
    current = dict(db.execute(select(CVE.id, CVE.kev)).all())
    changed = [{"id": i, "kev": i in ids} for i, flag in current.items() if flag != (i in ids)]
    _bulk_update(db, changed)
    return len(changed)


# --- package identifiers (PURL), answered by OSV ---
PURL_TYPES = ("apk", "cargo", "composer", "deb", "gem", "golang", "hex", "maven", "npm", "nuget", "pub", "pypi")
_PURL = re.compile(r"pkg:([a-z][a-z0-9.+\-]*)/([^@?#\s]+)(?:@([^?#\s]+))?(\?[^#\s]*)?(?:#\S*)?", re.I)
_CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")


def split_purl(purl: str) -> dict | None:
    """{type, name, version, base}. base is the PURL without its version."""
    m = _PURL.fullmatch(purl.strip().replace("/@", "/%40"))
    if not m:
        return None
    kind = m[1].lower()
    return {"type": kind, "name": unquote(m[2]), "version": unquote(m[3] or ""), "base": f"pkg:{kind}/{m[2]}{m[4] or ''}"}


def ask_osv(http: httpx.Client, purl: str, version: str) -> dict[str, str]:
    """{cve id: advisory id} for a package. Without a version OSV lists everything ever reported."""
    body = {"package": {"purl": split_purl(purl)["base"]}}
    if version:
        body["version"] = version
    found: dict[str, str] = {}
    for _ in range(20):
        r = http.post(OSV_API, json=body)
        r.raise_for_status()
        data = r.json()
        for v in data.get("vulns", []):
            if not v.get("withdrawn"):
                for name in (v["id"], *(v.get("aliases") or []), *(v.get("upstream") or [])):
                    if m := _CVE_ID.search(name):
                        found.setdefault(m[0], v["id"])
        if not data.get("next_page_token"):
            return found
        body["page_token"] = data["next_page_token"]
    raise RuntimeError("OSV sent too many pages")


def refresh_osv(p: Product, http: httpx.Client) -> None:
    """Updates p.osv. If OSV cannot be reached the previous answer is kept and the problem is noted."""
    if not p.purl:
        p.osv, p.osv_error = {}, ""
        return
    version = parse_user_version(p.version or split_purl(p.purl)["version"])
    single = version[0] if version and version[0] == version[1] else ""
    try:
        p.osv, p.osv_error = ask_osv(http, p.purl, single), ""
    except Exception as e:
        p.osv_error = f"Could not ask OSV about this package: {e}"[:500]
