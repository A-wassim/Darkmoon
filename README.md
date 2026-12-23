# Darkmoon CTI

A self-hosted threat intelligence platform. It tells you which new vulnerabilities affect your software, whether your data has leaked, and what ransomware groups are doing.

![Vulnerabilities ranked by priority](docs/images/vulnerabilities.png)

## Features

- **Vulnerabilities:** matches CVEs to your products and ranks what to fix first (NVD, EPSS, CISA KEV)
- **Dark web and breaches:** watches for your emails, domains and keywords, including on `.onion` pages
- **Ransomware:** victims, group profiles, ransom notes, YARA rules and IoCs
- **Alerts:** in the app and by email

## Install

Needs Linux and Python 3.12.

```bash
git clone https://github.com/A-wassim/Darkmoon.git darkmoon
cd darkmoon
./run.sh you@example.com
```

Open <http://localhost:8000> and sign in with the password shown in the terminal. Stop with `Ctrl+C`.

For servers there is a [Docker setup](docs/USAGE.md#docker).

## Good to know

- This is a **beta** without two-factor login. Run it on your own machine or a trusted network, not on the open internet.
- API keys are optional. A free [Ransomware.live](https://www.ransomware.live/my) key adds ransom notes and IoCs. Its data is for internal use only and may not be republished.
- `.onion` pages need Tor (`sudo apt install tor`).

More: [Usage](docs/USAGE.md) · [Architecture](docs/ARCHITECTURE.md)

## Credits

Data from [NVD](https://nvd.nist.gov/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [EPSS](https://www.first.org/epss/), [OSV](https://osv.dev/), [Have I Been Pwned](https://haveibeenpwned.com/) and [Ransomware.live](https://www.ransomware.live/).
This product uses the NVD API but is not endorsed or certified by the NVD.

[MIT licence](LICENSE)
