# Darkmoon CTI

A self-hosted threat intelligence platform for small security teams. It watches for your organisation in breach data and ransomware leak sites, matches new CVEs to the software you run, and alerts you in the app and by email.

> **Beta.** New software, tested but not independently audited. Run it on your own machine or a trusted network, not on the open internet.

![Vulnerabilities ranked by priority](docs/images/vulnerabilities.png)

| | |
|---|---|
| ![Dashboard](docs/images/dashboard.png) | ![CVE details](docs/images/cve.png) |

*Screenshots use public CVE data and invented organisations.*

## Features

- **CVE monitoring:** NVD, EPSS and CISA KEV data matched to your products by vendor, version and platform. Confirmed and possible matches are kept apart, and every decision is recorded.
- **Dark web and breach monitoring:** email addresses, domains, names and keywords, checked against Have I Been Pwned, ransomware leak sites and pages you choose, including `.onion` pages through Tor.
- **Ransomware intelligence:** victims, trends, group profiles, YARA rules, ransom notes and indicators of compromise from Ransomware.live.
- **Alerts:** in the app and by email, by topic and severity.
- **Private:** one process pair and one database file on your own machine. Two roles, audit log, encrypted API keys, backup and restore.

## Install

Copy the repository address from the green **Code** button on GitHub and use it in place of `REPOSITORY-ADDRESS`:

```bash
git clone REPOSITORY-ADDRESS darkmoon
cd darkmoon
```

## Start

You need Linux and Python 3.12. Nothing else: no Docker, Node or database server.

```bash
./run.sh you@example.com
```

The first start installs the dependencies, creates the database and prints a password for your admin account. Open <http://localhost:8000>, sign in, and change the password under **My account**. The first CVE import takes a minute or more; products are matched when it finishes.

After that, start it with `./run.sh`. To use another port: `PORT=9000 ./run.sh`.

## Stop

Press `Ctrl+C` in the terminal where it runs and wait for "Stopped." It finishes running jobs first, for two minutes at most.

Only one copy can run at a time. If the worker or the website crashes, the other one stops too and the terminal says so.

## Update

Stop the platform, then:

```bash
git pull
./run.sh
```

If the database structure changed, a backup is made first.

## First steps

1. **Products → Add product.** Pick a suggestion when one appears. Set your exact version and what it runs on: this is what makes matches accurate. If related names are shown, select those that apply.
2. **Indicators → Add indicator.** Start with your company domain.
3. **Settings** (admin): add the email server, then press **Send test email**. Gmail and many others need an *app password*, made in your account's security settings. Until email works, alerts wait up to 7 days and are then sent together.
4. **Alerts → Alert preferences.** Select what reaches you in the app and by email, and from what severity. Here you can also ask for new ransomware victims from your country or industry.

### Working with CVEs

| Word | Meaning |
|---|---|
| Confirmed | Product, vendor, version and system all fit |
| Possible | Something is unclear. The reason is shown, and often you can fix it for all CVEs at once by completing the product |
| Priority | What to fix first, 0 to 100: severity (40), known exploited (25), exploit likelihood (25), importance of the product (10). Possible matches rank 10 lower |

Open a CVE to record a decision: affected, not affected, fixed, risk accepted (with a reason and an optional review date) or ignored. Select several in the list to decide on them together. Every decision is kept in the history.

After you update software, change its version under **Products**. CVEs that no longer apply are marked fixed. If an accepted risk gets worse or its review date arrives, you get an alert.

### Ransomware pages

The overview shows who is attacking, where and in which industries. A group's page shows how it works and warns you when a CVE linked to it is open on one of your products.

Without a key, Ransomware.live allows one request a minute. The last 12 months of victims therefore need about 15 minutes on the first start, and the YARA rules of all groups about 8 hours, the most active groups first. This continues where it stopped after a restart. Opening a group moves it to the front.

### Rules for Ransomware.live data

The platform is built to respect the [Ransomware.live terms](https://www.ransomware.live/api). It asks for news once an hour and never more than every 30 minutes, keeps a local copy, and answers all searches from that copy. Your part:

- Use your own key, and only one. Never put it in Git or share it.
- Do not publish the data: no database, CSV export, YARA or note collection, and no screenshots full of victims.
- Give accounts only to people in your own organisation. Do not run it as a public website or offer its data to others as a service.

### API keys

All optional. Enter them under **Settings → Data sources**. They are stored encrypted, never in a file you might commit.

| Key | What it adds |
|---|---|
| Ransomware.live (free, from <https://www.ransomware.live/my>) | Ransom notes and most indicators of compromise, and much faster collection. The service without a key is [not meant for business use](https://www.ransomware.live/api) |
| Have I Been Pwned (paid) | Checking email addresses |

## Back up and restore

Backups are safe to make while the platform runs. Run these from the `backend` folder:

```bash
cd backend
../.venv/bin/python -m app.manage backup
```

This makes a folder such as `backups/cti-20261223-180000-000000`. Keep it private: it holds your data and the key that decrypts your saved passwords. Copy it to another disk to survive a disk failure.

To restore, stop the platform first:

```bash
../.venv/bin/python -m app.manage restore ../backups/cti-20261223-180000-000000
```

It checks the backup, asks for confirmation, and saves your current data as another backup before replacing it.

When an update changes the database structure, `run.sh` makes a backup in `backups/` by itself first.

## Other commands

Run these from the `backend` folder too.

| Task | Command |
|---|---|
| New password for an admin, or a new admin | `../.venv/bin/python -m app.manage create-admin you@example.com` |
| Update the database structure (`run.sh` does this) | `../.venv/bin/python -m app.manage migrate` |
| Install the test tools, once | `../.venv/bin/pip install -r requirements-dev.txt` |
| Run the tests (they use a temporary database) | `../.venv/bin/python -m pytest` |

Logs appear in the terminal. To keep them as well: `./run.sh 2>&1 | tee darkmoon.log`. Job results and the activity log are under **System**.

## Options

Set these as environment variables, for example `NVD_YEARS=2022,2023,2024 ./run.sh`.

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8000` | Web port |
| `NVD_YEARS` | last year and this year | CVE years to load. Older CVEs are missed unless you add their years. |
| `DATA_DIR` | `data` | Where the database and key are kept |
| `BACKUP_DIR` | `backups` | Where backups are saved |
| `DATABASE_URL` | SQLite in `DATA_DIR` | Use PostgreSQL instead |
| `TOR_PROXY` | `socks5h://127.0.0.1:9050` | Tor, needed only for `.onion` pages |
| `SESSION_HOURS` | `12` | How long a login lasts |

## Docker

For a server, `docker-compose.yml` runs the platform with PostgreSQL behind HTTPS. This setup is newer and less tested than `run.sh`.

```bash
cp .env.example .env      # then set POSTGRES_PASSWORD and DOMAIN in it
docker compose up -d --build
docker compose exec api python -m app.manage create-admin you@example.com
```

| Task | Command |
|---|---|
| Stop | `docker compose down` (never add `-v`: that deletes all data) |
| Logs | `docker compose logs -f` |
| Include Tor for `.onion` pages | `docker compose --profile tor up -d` |
| Back up the database | `docker compose exec -T db pg_dump -U cti -Fc cti > cti.dump` |
| Back up the encryption key | `docker compose cp api:/data/secret.key .` |
| Restore into a running, new installation | `docker compose stop api worker`, then `docker compose exec -T db pg_restore -U cti -d cti --clean --if-exists < cti.dump`, then `docker compose cp secret.key api:/data/secret.key` and `docker compose start api worker` |

It starts with an empty database of its own and does not use the one from `run.sh`.

## Limits

- Indicators of compromise are collected automatically and can contain mistakes. Check the list before you block anything with it.
- Not tested against the real service: Have I Been Pwned email lookup. Email was tested with a local mail server using encryption and a login, not yet with a provider such as Gmail.
- Watched pages are read one by one: links are not followed, and pages that need a login, a captcha or JavaScript cannot be monitored.
- CVE data goes back to the start of last year, except for products with a PURL, whose older CVEs are fetched one by one.
- There is no two-factor login. Keep the platform on your own machine or a trusted network.
- Ahmia is not used, because its robots.txt forbids automated searches.

How it works inside: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Data sources and credits

The platform contains no threat data. Each installation downloads its own from:

| Source | Notes |
|---|---|
| [NVD](https://nvd.nist.gov/) | This product uses the NVD API but is not endorsed or certified by the NVD |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known exploited vulnerabilities |
| [EPSS](https://www.first.org/epss/) by FIRST | Exploit prediction scores |
| [OSV](https://osv.dev/) | Vulnerabilities of software packages |
| [Have I Been Pwned](https://haveibeenpwned.com/) | Breach data, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| [Ransomware.live](https://www.ransomware.live/) | Ransomware data, for internal use only: see the rules above |

Their terms apply to you when you use the platform.

## Contributing

Bug reports and pull requests are welcome. Run the tests before you open one, and never include API keys or data from your own installation.

## Licence

[MIT](LICENSE)
