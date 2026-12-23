from datetime import datetime

from fastapi import HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

SIZE = 50


def dump(row, *exclude: str) -> dict:
    out = {}
    for attr in row.__mapper__.column_attrs:
        if attr.key not in exclude:
            v = getattr(row, attr.key)
            out[attr.key] = v.isoformat() if isinstance(v, datetime) else v
    return out


def paginate(db: Session, stmt, page: int, render) -> dict:
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery()))
    rows = db.execute(stmt.limit(SIZE).offset((page - 1) * SIZE)).all()
    return {"total": total, "page": page, "size": SIZE, "items": [render(*r) for r in rows]}


Page = Query(1, ge=1, le=100000)


def owned(db: Session, model, id_: int, user):
    row = db.get(model, id_)
    if row is None or row.user_id != user.id:
        raise HTTPException(404, "Not found")
    return row
