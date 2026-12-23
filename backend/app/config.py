"""Process configuration. Anything an admin changes at runtime lives in the Setting table."""
import os
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.getenv("DATA_DIR", ROOT / "data"))
FRONTEND_DIR = Path(os.getenv("FRONTEND_DIR", ROOT / "frontend"))
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{DATA_DIR / 'cti.db'}")
# Off by default so plain http://localhost works; docker-compose turns it on behind TLS.
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "0") == "1"
SESSION_HOURS = int(os.getenv("SESSION_HOURS", "12"))
# SOCKS proxy used only for .onion pages. socks5h resolves names inside Tor.
TOR_PROXY = os.getenv("TOR_PROXY", "socks5h://127.0.0.1:9050")
USER_AGENT = "cti-platform/1.0"


def ensure_data_dir() -> None:
    """Create the data folder, readable by this account only (it holds the database and the key)."""
    DATA_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    if DATA_DIR.stat().st_mode & 0o077:
        DATA_DIR.chmod(0o700)


def nvd_years() -> list[int]:
    """Yearly NVD feeds to load. More years find older CVEs but take longer and use more disk."""
    raw = os.getenv("NVD_YEARS", "")
    if raw.strip():
        return sorted({int(y) for y in raw.split(",") if y.strip()})
    year = datetime.now(timezone.utc).year
    return [year - 1, year]
