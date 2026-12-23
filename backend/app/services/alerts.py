from dataclasses import dataclass

from sqlalchemy.orm import Session

from ..models import Alert

RANK = {"": 0, "none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# More new items than this at once become one summary alert (first import, new product, ...).
BURST = 10


@dataclass
class Item:
    title: str
    message: str
    severity: str
    link: str


def raise_alerts(db: Session, user_id: int, kind: str, items: list[Item], summary: str, summary_link: str) -> None:
    if not items:
        return
    if len(items) > BURST:
        top = sorted(items, key=lambda i: -RANK.get(i.severity, 0))
        message = "Most severe:\n" + "\n".join(f"- [{i.severity or 'unrated'}] {i.title}" for i in top[:5])
        items = [Item(f"{len(items)} {summary}", message, top[0].severity, summary_link)]
    for i in items:
        db.add(Alert(user_id=user_id, type=kind, title=i.title, message=i.message,
                     severity=i.severity or "medium", link=i.link))
