# ProbeSafe

Zero-execution threat intelligence and Indicator of Compromise (IOC) reputation platform. Check a domain, HTTP/HTTPS URL, public IPv4/IPv6 address, or SHA-256 hash against reputation providers and public threat feeds without opening the destination or leaking URL paths, queries, credentials, or local files.

[Repository](https://github.com/richa4u2006-arch/threat_intelligence) · [Download ZIP](https://github.com/richa4u2006-arch/threat_intelligence/archive/refs/heads/main.zip) · [Supabase & dashboard setup](docs/FEEDS.md)

*(Adapted from upstream [TrustIssues](https://github.com/shubhamrawat-gh/Trust-Issues) with a dark obsidian-navy & cyan cyber-forensic UI redesign, **ProbeSafe** branding, and pure-Python `pg8000` fallback support for Windows.)*

## Features

- **Single Indicator Checker (`/`):** Live indicator-type detection (`URL host`, `Domain`, `IPv4 / IPv6`, `SHA-256`), Inspection Telemetry deck, animated scanning globe, **Policy 0.2** priority score (0–100), separate 3-source **Provider vote**, searchable VirusTotal engine breakdown, domain registration/DNS/TLS facts, and offline A4 PDF export (**Get report**).
- **Bulk Check & Extract IOCs:** Parse `.txt`, `.csv`, and `.log` files (up to 1 MB) or pasted logs completely inside the browser. Run **Extended check** (up to 10 live lookups), **Check database** (up to 500 indicators against local Supabase feeds), or **Export CSV** (formula-escaped).
- **Threat Intelligence Dashboard (`/dashboard`):** Live feed health, 4 KPI cards, 7-day UTC calendar, Repeat IPs trend chart, interactive 3D C2 locations globe, Country/C2-tag rankings, filterable feed records table, and slide-over details drawer with one-click **Open in checker** handoff.

## Run locally

Install **Node.js 22+** (24 LTS or 26 LTS) and **Python 3.11+** with `pip` and `venv`. No database is required for live checks.

```sh
git clone https://github.com/richa4u2006-arch/threat_intelligence.git
cd threat_intelligence
npm run setup
```

> **Windows PowerShell note:** If PowerShell's execution policy blocks `npm.ps1`, use `npm.cmd` (for example `npm.cmd run setup`, `npm.cmd run dev`, `npm.cmd start`).

Setup installs Node and Python dependencies and creates `.env` from [the template](.env.example).

1. Add your VirusTotal key to `VIRUSTOTAL_API_KEY` in `.env` (VirusTotal covers all four input types). Leave the other settings at their defaults or add optional keys below.
2. Run `npm run dev` (development: frontend on [127.0.0.1:8343](http://127.0.0.1:8343), FastAPI on port `8342`) or `npm start` / [Start-TrustIssues.cmd](Start-TrustIssues.cmd) (production export served on [127.0.0.1:8341](http://127.0.0.1:8341)).
3. Open the app, paste an indicator, and click **Check**. Click **Get report** to download a ProbeSafe PDF report.

Keep `.env` private (it is excluded by `.gitignore`). Restart the server after editing `.env`. The default local limit is `40` checks per day (`DAILY_CHECK_LIMIT=40`); restarting resets the in-memory counter when no database is configured.

## Read a result

The 0–100 priority score ranks review urgency using the highest current source priority within a 30-day freshness window (**Policy 0.2** — scores are never added across providers). The separate **Provider vote** reports **Unknown** when fewer than three scoring providers give a verdict. A quarantine tag means review only — ProbeSafe never blocks traffic or saves check history.

## Additional providers

| Optional `.env` key | Adds |
| --- | --- |
| `ABUSECH_AUTH_KEY` | ThreatFox domains, MalwareBazaar hashes, and abuse.ch threat feeds |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing HTTPS homepage checks (completes 3-source domain vote) |
| `ABUSEIPDB_API_KEY` | AbuseIPDB IP abuse confidence reports |
| `IPINFO_TOKEN` | IPinfo ASN, network, and country context |
| `OTX_KEY` | AlienVault OTX community pulse mentions |

## Database & Windows compatibility

To enable `/dashboard`, bulk **Check database**, and persistent daily quotas, follow [docs/FEEDS.md](docs/FEEDS.md) to configure Supabase PostgreSQL (`DATABASE_URL` using the **Session pooler** on port `5432` with `?sslmode=require`, and `ENABLE_FEEDS=1`).

- If Windows Smart App Control / Application Control blocks the compiled `psycopg_binary` DLL, ProbeSafe automatically falls back to pure-Python `pg8000` via [server/pgcompat.py](server/pgcompat.py).

## Development and tests

Run the Python backend unit tests:

```sh
.venv\Scripts\python.exe -m pytest -q server/test_evidence.py server/test_providers.py server/test_timestamps.py
```

*(Run `.venv\Scripts\python.exe -m pytest -q` or `.venv/bin/python -m pytest -q` on systems where `psycopg` loads natively.)*

Run the browser logic tests with Node.js 22.6+:

```sh
node --experimental-strip-types --test tests/indicators.mjs tests/timestamps.mjs
```
