# Usage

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

## Running on a server

Install it in your home folder on the server and start it once with `./run.sh you@example.com` to create your account. Then stop it and let the system start it from now on. Run this in the project folder:

```bash
sudo tee /etc/systemd/system/darkmoon.service > /dev/null <<EOF
[Unit]
Description=Darkmoon CTI
Wants=network-online.target
After=network-online.target

[Service]
User=$USER
WorkingDirectory=$PWD
ExecStart=$PWD/run.sh
Restart=on-failure
RestartSec=30
KillMode=mixed
TimeoutStopSec=150

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl enable --now darkmoon
```

| Task | Command |
|---|---|
| Is it running? | `systemctl status darkmoon` |
| Stop, start, restart | `sudo systemctl stop darkmoon`, `start`, `restart` |
| Logs | `journalctl -u darkmoon -f` |

It only answers on the server itself, which keeps it off the network. To open it from your own computer, use an SSH tunnel and then visit <http://localhost:8000>:

```bash
ssh -L 8000:localhost:8000 user@server-address
```

## Update

Stop the platform, then run `git pull` and start it again. If the database structure changed, a backup is made first.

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
| Install the test tools, once | `../.venv/bin/python -m pip install -r requirements-dev.txt` |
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

To restore, start a new installation, then run this in the folder with your two backup files. It replaces all data in the new installation:

```bash
docker compose stop api worker
docker compose exec -T db pg_restore -U cti -d cti --clean --if-exists < cti.dump
docker compose run --rm -T --no-deps api sh -c 'umask 077; cat > /data/secret.key' < secret.key
docker compose start api worker
```

Keep both backup files private. The key only exists once you have saved an API key or email password.

It starts with an empty database of its own and does not use the one from `run.sh`.

### Access for a team

For a team on the same internal network. Nothing is opened to the internet; the server only needs outgoing internet access to download its data.

1. Install the Docker setup on a machine that stays on, and give it a fixed IP address.
2. In `.env`, set `DOMAIN` to that address, for example `DOMAIN=192.0.2.50`. A name ending in `.internal` also works if your DNS knows it. Other internal endings such as `.lan` do not.
3. Start it and create the first admin, as shown above.
4. The admin adds each person under **Users → Add user**. The temporary password is shown once, and is changed under **My account**.
5. Everyone opens `https://` followed by the address. The browser warns about the self-signed certificate the first time.
6. Under **Settings**, enter the same address as **Address of this platform**, so that links in emails work.

To remove the browser warning, install the root certificate on the computers: `docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt .`

**In a virtual machine,** set its network to **bridged**. With **NAT**, the usual default, only the computer that runs the VM can reach it. Bridging often does not work over Wi-Fi, so use a network cable.

**If colleagues cannot open it,** check that they can `ping` the address and that no firewall blocks port 443.

There is no two-factor login, so do not forward a port to it on your router.

**What is shared:** ransomware data, CVE data, watched pages and settings. **What is not:** products, indicators, findings, decisions and alerts belong to the user who added them, and others cannot see them.

## Limits

- Indicators of compromise are collected automatically and can contain mistakes. Check the list before you block anything with it.
- Not tested against the real service: Have I Been Pwned email lookup. Email was tested with a local mail server using encryption and a login, not yet with a provider such as Gmail.
- Watched pages are read one by one: links are not followed, and pages that need a login, a captcha or JavaScript cannot be monitored.
- CVE data goes back to the start of last year, except for products with a PURL, whose older CVEs are fetched one by one.
- There is no two-factor login. Keep the platform on your own machine or a trusted network.
- Ahmia is not used, because its robots.txt forbids automated searches.

How it works inside: [Architecture](ARCHITECTURE.md)
