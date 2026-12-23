from datetime import datetime

from sqlalchemy import JSON, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base, UTCDateTime, now


def _user_fk():
    return mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    email: Mapped[str] = mapped_column(String(254), unique=True)
    password_hash: Mapped[str] = mapped_column(String(100))
    role: Mapped[str] = mapped_column(String(10), default="analyst")  # admin | analyst
    is_active: Mapped[bool] = mapped_column(default=True)
    notify_email: Mapped[str] = mapped_column(String(254), default="")
    email_alerts: Mapped[bool] = mapped_column(default=True)
    alert_prefs: Mapped[dict] = mapped_column(JSON, default=dict)  # see services.alerts.preferences
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class LoginSession(Base):
    __tablename__ = "sessions"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = _user_fk()
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime)


class Indicator(Base):
    __tablename__ = "indicators"
    __table_args__ = (UniqueConstraint("user_id", "type", "value"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = _user_fk()
    type: Mapped[str] = mapped_column(String(10))  # email | username | domain | keyword | group
    value: Mapped[str] = mapped_column(String(254))
    schedule: Mapped[str] = mapped_column(String(10), default="daily")  # hourly | daily | weekly
    severity: Mapped[str] = mapped_column(String(10), default="auto")
    active: Mapped[bool] = mapped_column(default=True)
    note: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    last_checked: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_error: Mapped[str] = mapped_column(Text, default="")
    next_run: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class Finding(Base):
    """One hit. The content_hash row outlives its text so purged or ignored hits never re-alert."""
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("indicator_id", "content_hash"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    indicator_id: Mapped[int] = mapped_column(ForeignKey("indicators.id", ondelete="CASCADE"), index=True)
    source: Mapped[str] = mapped_column(String(60))
    url: Mapped[str] = mapped_column(Text, default="")
    title: Mapped[str] = mapped_column(Text, default="")
    snippet: Mapped[str] = mapped_column(Text, default="")
    content_hash: Mapped[str] = mapped_column(String(64))
    confidence: Mapped[int]
    severity: Mapped[str] = mapped_column(String(10))
    # new | reviewed | false_positive | ignored | expired
    status: Mapped[str] = mapped_column(String(15), default="new")
    locked: Mapped[bool] = mapped_column(default=False)
    seen_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now, index=True)
    indicator: Mapped[Indicator] = relationship()


class WatchedPage(Base):
    __tablename__ = "watched_pages"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120))
    url: Mapped[str] = mapped_column(String(1000), unique=True)
    active: Mapped[bool] = mapped_column(default=True)
    last_checked: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_error: Mapped[str] = mapped_column(Text, default="")


class Product(Base):
    __tablename__ = "products"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = _user_fk()
    vendor: Mapped[str] = mapped_column(String(120), default="")
    name: Mapped[str] = mapped_column(String(200))
    version: Mapped[str] = mapped_column(String(80), default="")
    cpe: Mapped[str] = mapped_column(String(300), default="")
    purl: Mapped[str] = mapped_column(String(300), default="")
    platform: Mapped[str] = mapped_column(String(10), default="")  # "" = not said, else a services.cve.PLATFORMS key
    importance: Mapped[str] = mapped_column(String(10), default="normal")  # low | normal | high | critical
    context: Mapped[str] = mapped_column(String(200), default="")
    also: Mapped[list] = mapped_column(JSON, default=list)  # other "vendor/product" names chosen by the user
    osv: Mapped[dict] = mapped_column(JSON, default=dict)  # {cve id: advisory id}, the last OSV answer for the PURL
    osv_error: Mapped[str] = mapped_column(Text, default="")
    active: Mapped[bool] = mapped_column(default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class CVE(Base):
    __tablename__ = "cves"
    id: Mapped[str] = mapped_column(String(25), primary_key=True)
    summary: Mapped[str] = mapped_column(Text)
    cvss: Mapped[float | None]
    severity: Mapped[str] = mapped_column(String(10), default="")
    vector: Mapped[str] = mapped_column(String(300), default="")
    published: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    modified: Mapped[datetime] = mapped_column(UTCDateTime)
    epss: Mapped[float | None]
    kev: Mapped[bool] = mapped_column(default=False)
    references: Mapped[list] = mapped_column(JSON, default=list)


class CpeRange(Base):
    """One vulnerable CPE criterion from NVD, split up so it can be indexed."""
    __tablename__ = "cpe_ranges"
    __table_args__ = (Index("ix_cpe_product_vendor", "product", "vendor"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("cves.id", ondelete="CASCADE"), index=True)
    vendor: Mapped[str] = mapped_column(String(200))
    product: Mapped[str] = mapped_column(String(300))
    version: Mapped[str] = mapped_column(String(200))
    update: Mapped[str] = mapped_column(String(200))
    start_incl: Mapped[str | None] = mapped_column(String(200))
    start_excl: Mapped[str | None] = mapped_column(String(200))
    end_incl: Mapped[str | None] = mapped_column(String(200))
    end_excl: Mapped[str | None] = mapped_column(String(200))
    needs: Mapped[str] = mapped_column(String(300), default="")  # platforms it is limited to, comma separated


class CVEProduct(Base):
    __tablename__ = "cve_products"
    __table_args__ = (UniqueConstraint("product_id", "cve_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(ForeignKey("cves.id", ondelete="CASCADE"), index=True)
    product_id: Mapped[int] = mapped_column(ForeignKey("products.id", ondelete="CASCADE"), index=True)
    matched_on: Mapped[str] = mapped_column(String(300))
    confidence: Mapped[str] = mapped_column(String(10), default="possible")  # confirmed | possible
    doubt: Mapped[str] = mapped_column(String(300), default="")  # why it is only possible
    reviewed: Mapped[bool] = mapped_column(default=False)  # an analyst confirmed it; matching no longer changes that
    current: Mapped[bool] = mapped_column(default=True)  # still matches today
    status: Mapped[str] = mapped_column(String(10), default="open")  # open | fixed | accepted | ignored | rejected
    reason: Mapped[str] = mapped_column(Text, default="")
    review_by: Mapped[datetime | None] = mapped_column(UTCDateTime)
    seen_severity: Mapped[str] = mapped_column(String(10), default="")
    seen_kev: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    cve: Mapped[CVE] = relationship()
    product: Mapped[Product] = relationship()


class CVEDecision(Base):
    """History of what was decided about a CVE on a product, and by whom."""
    __tablename__ = "cve_decisions"
    id: Mapped[int] = mapped_column(primary_key=True)
    link_id: Mapped[int] = mapped_column(ForeignKey("cve_products.id", ondelete="CASCADE"), index=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    actor: Mapped[str] = mapped_column(String(254))
    action: Mapped[str] = mapped_column(String(20))
    note: Mapped[str] = mapped_column(Text, default="")


class RansomGroup(Base):
    __tablename__ = "ransom_groups"
    name: Mapped[str] = mapped_column(String(120), primary_key=True)
    altname: Mapped[str] = mapped_column(String(300), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    victims_count: Mapped[int | None]
    first_seen: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_seen: Mapped[datetime | None] = mapped_column(UTCDateTime)
    # {sites: [{url, title, kind, up}], tactics: [{name, techniques: [{id, name, details}]}], tools: {kind: [name]}, cves: [id]}
    profile: Mapped[dict] = mapped_column(JSON, default=dict)
    detail_at: Mapped[datetime | None] = mapped_column(UTCDateTime)  # rules, notes and IoCs last fetched
    detail_pro: Mapped[bool] = mapped_column(default=False)  # fetched with an API key, so notes and IoCs were included
    wanted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)  # someone is looking at it: fetch it next


class RansomFile(Base):
    """A YARA rule file or a ransom note."""
    __tablename__ = "ransom_files"
    __table_args__ = (UniqueConstraint("group_name", "kind", "name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    group_name: Mapped[str] = mapped_column(String(120), index=True)
    kind: Mapped[str] = mapped_column(String(10), index=True)  # yara | note
    name: Mapped[str] = mapped_column(String(200))
    content: Mapped[str] = mapped_column(Text)
    fetched_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class RansomVictim(Base):
    __tablename__ = "ransom_victims"
    id: Mapped[int] = mapped_column(primary_key=True)
    ext_key: Mapped[str] = mapped_column(String(64), unique=True)
    victim: Mapped[str] = mapped_column(Text)
    group_name: Mapped[str] = mapped_column(String(120), index=True)
    domain: Mapped[str] = mapped_column(String(300), default="")
    country: Mapped[str] = mapped_column(String(10), default="")
    industry: Mapped[str] = mapped_column(String(120), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    attack_date: Mapped[datetime | None] = mapped_column(UTCDateTime)
    discovered: Mapped[datetime] = mapped_column(UTCDateTime, index=True)
    leak_url: Mapped[str] = mapped_column(Text, default="")
    permalink: Mapped[str] = mapped_column(Text, default="")


class VictimRule(Base):
    """'Tell me about new victims like this'. Empty fields match everything."""
    __tablename__ = "victim_rules"
    __table_args__ = (UniqueConstraint("user_id", "country", "industry", "group_name"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = _user_fk()
    country: Mapped[str] = mapped_column(String(10), default="")
    industry: Mapped[str] = mapped_column(String(120), default="")
    group_name: Mapped[str] = mapped_column(String(120), default="")
    after_id: Mapped[int] = mapped_column(default=0)  # only victims stored after the rule was made
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class VictimNotice(Base):
    """Who has already been told about which victim."""
    __tablename__ = "victim_notices"
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    victim_id: Mapped[int] = mapped_column(ForeignKey("ransom_victims.id", ondelete="CASCADE"), primary_key=True)


class IoC(Base):
    __tablename__ = "iocs"
    __table_args__ = (UniqueConstraint("group_name", "type", "value"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    group_name: Mapped[str] = mapped_column(String(120), index=True)
    type: Mapped[str] = mapped_column(String(20), index=True)
    value: Mapped[str] = mapped_column(String(1000))
    source: Mapped[str] = mapped_column(String(60))
    confidence: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class Alert(Base):
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = _user_fk()
    type: Mapped[str] = mapped_column(String(10))  # finding | cve | victim
    title: Mapped[str] = mapped_column(Text)
    message: Mapped[str] = mapped_column(Text, default="")
    severity: Mapped[str] = mapped_column(String(10), default="medium")
    link: Mapped[str] = mapped_column(String(300), default="")
    in_app: Mapped[bool] = mapped_column(default=True)  # False: exists only to be emailed
    is_read: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime, default=now, index=True)
    email_status: Mapped[str] = mapped_column(String(10), default="pending", index=True)  # pending | sent | failed | skipped
    email_attempts: Mapped[int] = mapped_column(default=0)
    email_next: Mapped[datetime] = mapped_column(UTCDateTime, default=now)


class NotificationLog(Base):
    __tablename__ = "notification_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = _user_fk()
    at: Mapped[datetime] = mapped_column(UTCDateTime, default=now)
    recipient: Mapped[str] = mapped_column(String(254))
    alerts: Mapped[int]
    status: Mapped[str] = mapped_column(String(10))
    error: Mapped[str] = mapped_column(Text, default="")


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime, default=now, index=True)
    actor: Mapped[str] = mapped_column(String(254))
    action: Mapped[str] = mapped_column(String(60))
    detail: Mapped[str] = mapped_column(Text, default="")


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(60), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


class JobRun(Base):
    __tablename__ = "job_runs"
    name: Mapped[str] = mapped_column(String(30), primary_key=True)
    requested: Mapped[bool] = mapped_column(default=False)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    ok_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    message: Mapped[str] = mapped_column(Text, default="")
