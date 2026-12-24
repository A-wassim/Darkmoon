# Darkmoon CTI

A self-hosted threat intelligence platform for individuals and small security teams. It answers three questions:

- **Is my software vulnerable?** New CVEs are matched to the products you use.
- **Has my data leaked?** Your domains, emails and keywords are checked against breaches, leak sites and dark web pages.
- **What are ransomware groups doing?** Victims, trends and group profiles in one place.

Everything runs on your own machine.

![Dashboard](docs/images/dashboard.png)

## What it does

### Vulnerabilities

Add your products with their version, and Darkmoon compares them with NVD data every day. Each CVE gets a priority from 0 to 100, based on severity, real-world exploitation (CISA KEV), exploit likelihood (EPSS) and how important the product is to you.

![CVEs ranked by priority](docs/images/vulnerabilities.png)

Open a CVE to see why it matched and record a decision: affected, not affected, fixed or risk accepted. When you update a product's version, CVEs that no longer apply are closed automatically.

![CVE details and decisions](docs/images/cve.png)

### Dark web and breaches

Add an email address, domain, username or keyword, and choose how often to check it. Darkmoon looks in ransomware leak sites, Have I Been Pwned and any public page you add, including `.onion` pages through Tor. The same hit is never reported twice.

![Findings](docs/images/findings.png)

### Ransomware

See which groups are active and which countries and industries they target. Group profiles show their techniques, tools and linked CVEs, with a warning if one of those CVEs is open on your products. Ransom notes, YARA rules and IoCs can be searched and downloaded.

![Ransomware overview](docs/images/ransomware.png)

### Alerts

Get alerts in the app and by email. Choose the topics and the minimum severity, and follow new ransomware victims by country, industry or group.

*Screenshots use public CVE data and invented organisations.*

## Install

Needs Linux and Python 3.12. On Ubuntu or Debian, first run `sudo apt install git python3-venv`.

```bash
git clone https://github.com/A-wassim/Darkmoon.git darkmoon
cd darkmoon
./run.sh you@example.com
```

Open <http://localhost:8000> and sign in with the password shown in the terminal. The first CVE import takes about a minute. Stop with `Ctrl+C`.

To run it in a virtual machine and start it automatically, see [Running on a server](docs/USAGE.md#running-on-a-server). For several people, use the [team setup](docs/USAGE.md#access-for-a-team) with Docker, PostgreSQL and HTTPS.

### Optional extras

| Extra | Adds |
|---|---|
| [Ransomware.live key](https://www.ransomware.live/my) (free) | Ransom notes and most IoCs |
| [Have I Been Pwned key](https://haveibeenpwned.com/API/Key) (paid) | Checking email addresses |
| Tor (`sudo apt install tor`) | Watching `.onion` pages |
| Email server | Alerts by email |

## Good to know

- This is a **beta** without two-factor login. Run it on your own machine or a trusted network, not on the open internet.
- Several people can use one installation, but each user has their own products, indicators, findings and alerts. There is no shared team workspace yet.
- Only monitor pages you are allowed to access. Darkmoon never logs in to sites and follows `robots.txt`.
- Ransomware.live data is for internal use only and may not be republished.

**Built with** Python, FastAPI, SQLAlchemy, SQLite or PostgreSQL, and plain JavaScript.

**Read more:** [Usage guide](docs/USAGE.md) · [Architecture](docs/ARCHITECTURE.md)

## Credits

Data from [NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [EPSS](https://www.first.org/epss/), [OSV](https://osv.dev/), [Have I Been Pwned](https://haveibeenpwned.com/) and [Ransomware.live](https://www.ransomware.live/). This product uses the NVD API but is not endorsed or certified by the NVD.

Released under the [MIT licence](LICENSE).
