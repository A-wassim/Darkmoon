# Architecture

```
Browser ──JSON──> API (FastAPI) ──> Database <── Worker ──> NVD, EPSS, CISA KEV, OSV
                                                        ──> Ransomware.live
                                                        ──> Have I Been Pwned
                                                        ──> Watched pages
                                                        ──> Email server
```

The API and the worker are separate processes that share only the database. The API also calls out in three cases: looking up a product's PURL, sending a test email, and looking up a watched page's address when it is saved.

## Code map

| Path | Job |
|---|---|
| `backend/app/routers/` | HTTP endpoints: check input and ownership, then call a service |
| `backend/app/services/` | The actual logic, usable without HTTP |
| `backend/app/worker.py` | Scheduler and job list |
| `backend/app/models.py` | Tables. Every change needs a migration in `backend/migrations/`. Do not use batch rebuilds on existing tables: on SQLite they delete rows in linked tables |
| `backend/app/security.py` | Passwords, sessions, throttling, encrypted settings, audit log |
| `backend/app/manage.py` | Command-line tasks |
| `frontend/app.js`, `ui.js` | Pages, and the shared parts they are built from |

## Decisions

**One worker instead of Celery and Redis.** The schedule and results live in the database, so there are two fewer services to run. It checks every 10 seconds what is due and runs jobs side by side. A failed job is retried after 30 minutes. A lock file allows only one worker, because two would collide during imports and send emails twice.

**Plain JavaScript.** No build step and no Node. `ui.js` inserts all text as text, never as HTML, so scraped content cannot run as code.

**SQLite by default, PostgreSQL supported.** SQLite needs no server and handles one team well. The tests run on both. Avoid SQL that works on only one.

## How things work

**CVE data.** `services/cve.py` loads NVD's yearly files once, then the "modified" file daily. If a CVE has no CPE data from NVD, the reporter's own product list is used. When `parse_cve` changes, raise `PARSER` there: stored CVEs are then read again.

**CVE matching.** `services/matching.py`. A match is *confirmed* when the vendor, product, single version, version limits and platform all fit. Anything unclear makes it *possible*, with the reason stored in `doubt`. CVEs limited to another platform are left out. Products with a PURL are looked up at OSV.dev instead of by name; CVEs older than the loaded years are then fetched from NVD three at a time, to respect its limit.

**Names.** NVD splits some products over several names (nginx is mostly `nginx_open_source`). These are never guessed: the user picks them, and they are stored in `Product.also`.

**Decisions.** An analyst's decision is never overwritten by new data. It is looked at again only when the product itself is edited, when a fixed CVE starts matching again, or when an accepted risk reaches its review date. More than 10 new matches at once become one summary alert.

**Findings.** Each finding has a fingerprint, unique per indicator. When retention removes a finding's text the fingerprint stays, so the same hit is never reported twice. Other people's email addresses and long numbers are masked before anything is saved.

**Alerts.** Everything goes through `raise_alerts` in `services/alerts.py`. It applies each person's choices (`User.alert_prefs`: kind, channel, lowest severity) when the alert is made. An alert someone wants only by email is stored with `in_app` off, so it does not show in their list.

**Ransomware data.** `services/ransomware.py` fetches new victims and all group profiles every hour. `services/groups.py` adds the rest in the background, in rounds of one older month and one group: every 65 seconds without a key, because the free API allows one request a minute per endpoint, and every 20 seconds with one. Only the worker contacts Ransomware.live, never a visitor's click, because its terms forbid passing on users' queries. Opening a group only moves it to the front of the queue. If the platform was off for most of a day, the months in between are loaded again, since the list of latest victims is short.

**Ransomware victim alerts.** Rules match country, industry and group. Each hour the last week of victims is checked again, because countries and industries are often filled in later. `victim_notices` remembers who was told about which victim. A victim already found by one of the person's indicators is not reported twice.

**Email.** Waiting alerts for one person go out as one message. Failed sends are retried five times over about five hours. Without email settings alerts wait, up to 7 days, and the website says so. Saving new email settings gives recent failed alerts another chance.

## Security

- Every endpoint needs a login except login, logout and the health check. A test enforces this.
- Users see only their own indicators, findings, products and alerts. Other people's return "not found".
- Passwords use bcrypt. Session cookies cannot be read by JavaScript, and only their hash is stored.
- Requests that change data need a custom header, which other websites cannot send (CSRF protection).
- Watched pages may not point to private addresses. This is checked before and after connecting (SSRF protection). robots.txt is followed.
- API keys and the email password are encrypted with `data/secret.key`. This protects a leaked database, not a leaked `data` folder.
- Requests over 1 MB are refused, and login attempts are limited to 10 per 15 minutes for each address and each account.
- Packages are installed with hashes. To change one, edit `backend/requirements.in` and run `pip-compile --generate-hashes requirements.in` in `backend`.
- Patterns that run over outside text have length limits, so a crafted page cannot keep the worker busy. A test checks this.
- The data folder is readable only by the account that runs the platform.
