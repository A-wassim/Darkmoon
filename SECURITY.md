# Security

## Reporting a vulnerability

Please report security problems privately, not in a public issue: open the **Security** tab of this repository and choose **Report a vulnerability**. Describe the problem, how to reproduce it, and the version (`git log -1 --format=%h`).

Never include real API keys, passwords, or data from your own installation.

## Supported versions

Only the latest version on the `main` branch receives fixes.

## Known limitations

- There is no two-factor login. Do not expose the platform directly to the internet; use a VPN or a trusted network.
- Saved API keys are encrypted with a key kept in the same data folder. Protect that folder and its backups.
- The code has had an internal security review, but no independent audit.
