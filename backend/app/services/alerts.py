"""Creates alerts, following each person's choice of what they want to hear about and where."""
from dataclasses import dataclass

from sqlalchemy.orm import Session

from ..models import Alert, User

RANK = {"": 0, "none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# More new items than this at once become one summary alert (first import, new product, ...).
BURST = 10
KINDS = ("finding", "cve", "victim")
CHANNELS = ("app", "email")


@dataclass
class Item:
    title: str
    message: str
    severity: str
    link: str


def preferences(user: User) -> dict[str, dict[str, str]]:
    """{kind: {channel: lowest severity wanted, or "off"}}. Everything is on until someone changes it."""
    saved = user.alert_prefs or {}
    return {k: {c: saved.get(k, {}).get(c, "low") for c in CHANNELS} for k in KINDS}


def _add(db: Session, user_id: int, kind: str, i: Item, app: bool, email: bool) -> None:
    db.add(Alert(user_id=user_id, type=kind, title=i.title, message=i.message, severity=i.severity or "medium", link=i.link,
                 in_app=app, is_read=not app, email_status="pending" if email else "skipped"))


def _summary(items: list[Item], text: str, link: str) -> Item:
    top = sorted(items, key=lambda i: -RANK.get(i.severity, 0))
    message = "Most severe:\n" + "\n".join(f"- [{i.severity or 'unrated'}] {i.title}" for i in top[:5])
    return Item(f"{len(items)} {text}", message, top[0].severity, link)


def raise_alerts(db: Session, user_id: int, kind: str, items: list[Item], summary: str, summary_link: str,
                 always: bool = False) -> None:
    """always: something the person asked to be reminded of, so the severity limit does not apply."""
    if not items:
        return
    user = db.get(User, user_id)
    wanted = preferences(user)[kind]

    def pick(channel: str) -> list[Item]:
        level = wanted[channel]
        if level == "off" and not (always and channel == "app"):
            return []
        return [i for i in items if always or RANK.get(i.severity or "medium", 2) >= RANK[level]]
    app, email = pick("app"), pick("email") if user.email_alerts else []
    if len(app) <= BURST and len(email) <= BURST:
        for i in items:
            if i in app or i in email:
                _add(db, user_id, kind, i, i in app, i in email)
    elif app == email:
        _add(db, user_id, kind, _summary(app, summary, summary_link), True, True)
    else:
        for part, in_app in ((app, True), (email, False)):
            rows = [_summary(part, summary, summary_link)] if len(part) > BURST else part
            for i in rows:
                _add(db, user_id, kind, i, in_app, not in_app)
