# Architecture

```
Browser ──JSON──> API (FastAPI) ──> Database <── Worker ──> NVD, EPSS, CISA KEV
                                                        ──> Ransomware.live
                                                        ──> Have I Been Pwned
                                                        ──> Watched pages
                                                        ──> Email server
```

The API and the worker are separate processes that share only the database. The API also calls out in three cases: loading a ransomware group's details, sending a test email, and looking up a watched page's address when it is saved.

## Code map

| Path | Job |
|---|---|
| `backend/app/routers/` | HTTP endpoints: check input and ownership, then call a service |
| `backend/app/services/` | The actual logic, usable without HTTP |
| `backend/app/worker.py` | Scheduler and job list |
| `backend/app/models.py` | Tables. Every change needs a migration in `backend/migrations/` |
| `backend/app/security.py` | Passwords, sessions, throttling, encrypted settings, audit log |
| `backend/app/manage.py` | Command-line tasks |
| `frontend/app.js`, `ui.js` | Pages, and the shared parts they are built from |

## Decisions

**One worker instead of Celery and Redis.** The schedule and results live in the database, so there are two fewer services to run. It checks every 10 seconds what is due and runs jobs side by side. A failed job is retried after 30 minutes. A lock file allows only one worker, because two would collide during imports and send emails twice.

**Plain JavaScript.** No build step and no Node. `ui.js` inserts all text as text, never as HTML, so scraped content cannot run as code.

**SQLite by default, PostgreSQL supported.** SQLite needs no server and handles one team well. The tests run on both. Avoid SQL that works on only one.

## How things work

**CVE matching.** NVD's yearly files are loaded once, then the "modified" file daily. If a CVE has no CPE data from NVD, the reporter's own product list is used. A product matches when its name (or CPE), vendor and version fit; the reason is stored with the match. More than 10 new matches at once become one summary alert.

**Findings.** Each finding has a fingerprint, unique per indicator. When retention removes a finding's text the fingerprint stays, so the same hit is never reported twice. Other people's email addresses and long numbers are masked before anything is saved.

**Email.** Waiting alerts for one person go out as one message. Failed sends are retried five times over about five hours.

## Security

- Every endpoint needs a login except login, logout and the health check. A test enforces this.
- Users see only their own indicators, findings, products and alerts. Other people's return "not found".
- Passwords use bcrypt. Session cookies cannot be read by JavaScript, and only their hash is stored.
- Requests that change data need a custom header, which other websites cannot send (CSRF protection).
- Watched pages may not point to private addresses. This is checked before and after connecting (SSRF protection). robots.txt is followed.
- API keys and the email password are encrypted with `data/secret.key`. This protects a leaked database, not a leaked `data` folder.
- The data folder is readable only by the account that runs the platform.
