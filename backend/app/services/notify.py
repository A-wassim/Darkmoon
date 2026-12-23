"""Email delivery. Alerts waiting for the same person go out together as one message."""
import smtplib
import socket
import ssl
from collections import defaultdict
from datetime import timedelta
from email.message import EmailMessage
from html import escape

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from ..db import now
from ..models import Alert, NotificationLog, User
from ..security import get_setting, redact

RETRY_MINUTES = [1, 5, 15, 60, 240]
WAIT_DAYS = 7  # how long an alert waits for email to be set up; older news is not worth sending
MAX_LISTED = 50


def send_mail(db: Session, to: str, subject: str, text: str, html: str) -> None:
    cfg = {k: get_setting(db, f"smtp_{k}") for k in ("host", "port", "tls", "user", "password", "from")}
    if not cfg["host"] or not cfg["from"]:
        raise RuntimeError("SMTP server and sender address are not set")
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = cfg["from"], to, " ".join(subject.split())[:200]
    msg.set_content(text)
    msg.add_alternative(html, subtype="html")
    tls = ssl.create_default_context()
    if cfg["tls"] == "ssl":
        smtp = smtplib.SMTP_SSL(cfg["host"], int(cfg["port"]), timeout=30, context=tls)
    else:
        smtp = smtplib.SMTP(cfg["host"], int(cfg["port"]), timeout=30)
    with smtp:
        if cfg["tls"] == "starttls":
            smtp.starttls(context=tls)
        if cfg["user"]:
            try:
                smtp.login(cfg["user"], cfg["password"])
            except smtplib.SMTPServerDisconnected as e:  # how Gmail answers some wrong logins
                raise smtplib.SMTPAuthenticationError(535, b"The server hung up during login") from e
            except UnicodeEncodeError as e:  # its text would contain the password
                raise ValueError("The email username or password contains a special character. Type it again instead of pasting it") from e
        smtp.send_message(msg)


def is_configured(db: Session) -> bool:
    return bool(get_setting(db, "smtp_host") and get_setting(db, "smtp_from"))


def explain(e: Exception) -> str:
    """The usual mail problems in plain words, with the technical text after it."""
    if isinstance(e, smtplib.SMTPAuthenticationError):
        hint = ("The mail server refused the username or password. The username is usually your full email address. "
                "Gmail and similar services need an app password instead of your normal one")
    elif isinstance(e, ssl.SSLCertVerificationError):
        hint = "The mail server's security certificate is not trusted"
    elif isinstance(e, ssl.SSLError):
        hint = "The encryption setting does not fit this port. Use STARTTLS with 587 or TLS with 465"
    elif isinstance(e, smtplib.SMTPNotSupportedError):
        hint = "The mail server does not support this encryption or login method"
    elif isinstance(e, socket.gaierror):
        hint = "No mail server with this name was found. Check the server name"
    elif isinstance(e, (TimeoutError, ConnectionError, smtplib.SMTPServerDisconnected)):
        hint = "The mail server did not answer. Check the server name, port and encryption"
    elif isinstance(e, (smtplib.SMTPSenderRefused, smtplib.SMTPRecipientsRefused)):
        hint = "The mail server refused the sender or recipient address"
    else:
        return f"{type(e).__name__}: {e}"[:500]
    return f"{hint}. ({type(e).__name__}: {e})"[:500]


def retry_failed(db: Session) -> None:
    """After the email settings change: everything recent that did not go out gets another chance now."""
    db.execute(update(Alert).where(Alert.email_status.in_(("failed", "pending")), Alert.created_at > now() - timedelta(days=WAIT_DAYS))
               .values(email_status="pending", email_attempts=0, email_next=now()))


def render(alerts: list[Alert], base_url: str) -> tuple[str, str, str]:
    base = base_url.rstrip("/")
    subject = f"[CTI] {alerts[0].title}" if len(alerts) == 1 else f"[CTI] {len(alerts)} new alerts"
    text, html = [], []
    for a in alerts[:MAX_LISTED]:
        link = f"{base}/{a.link}"
        text.append(f"[{a.severity.upper()}] {a.title}\n{a.message}\n{link}\n")
        html.append(f'<div style="margin:0 0 20px"><b>[{escape(a.severity.upper())}] {escape(a.title)}</b>'
                    f'<p style="white-space:pre-line;margin:6px 0">{escape(a.message)}</p>'
                    f'<a href="{escape(link)}">Open in the platform</a></div>')
    if len(alerts) > MAX_LISTED:
        more = f"…and {len(alerts) - MAX_LISTED} more in your inbox: {base}/#/alerts"
        text.append(more)
        html.append(f"<p>{escape(more)}</p>")
    return subject, "\n".join(text), f'<div style="font-family:sans-serif;max-width:640px">{"".join(html)}</div>'


def send_pending(db: Session) -> str | None:
    db.execute(update(Alert).where(Alert.email_status == "pending", Alert.created_at < now() - timedelta(days=WAIT_DAYS))
               .values(email_status="skipped"))
    db.commit()
    if not is_configured(db):
        return None  # they wait, and the website says so
    pending = db.scalars(select(Alert).where(Alert.email_status == "pending", Alert.email_next <= now())
                         .order_by(Alert.id)).all()
    by_user = defaultdict(list)
    for a in pending:
        by_user[a.user_id].append(a)
    sent = failed = 0
    for user_id, alerts in by_user.items():
        user = db.get(User, user_id)
        to = user.notify_email or user.email
        if not user.email_alerts or not user.is_active:
            for a in alerts:
                a.email_status = "skipped"
            db.commit()
            continue
        error = ""
        try:
            send_mail(db, to, *render(alerts, get_setting(db, "public_url")))
        except Exception as e:
            error = redact(db, explain(e))
        for a in alerts:
            a.email_attempts += 1
            if not error:
                a.email_status = "sent"
            elif a.email_attempts > len(RETRY_MINUTES):
                a.email_status = "failed"
            else:
                a.email_next = now() + timedelta(minutes=RETRY_MINUTES[a.email_attempts - 1])
        db.add(NotificationLog(user_id=user_id, recipient=to, alerts=len(alerts),
                               status="failed" if error else "sent", error=error))
        db.commit()
        sent, failed = sent + (not error), failed + bool(error)
    return f"{sent} emails sent, {failed} failed" if sent or failed else None
