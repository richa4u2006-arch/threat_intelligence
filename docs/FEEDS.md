# Local feeds and dashboard

[ProbeSafe](../README.md) works with provider API keys alone. Add Supabase PostgreSQL for a shared quota, bulk database checks, and the `/dashboard` threat intelligence view.

## Setup

1. Create a Supabase project and run these three scripts in order in the **Supabase SQL Editor** (or apply them via migrations):
   1. [setup.sql](../server/setup.sql) — creates the private `classroom` schema and `classroom.usage` quota table.
   2. [feeds.sql](../server/feeds.sql) — creates `classroom.threat_indicators`, `classroom.threat_sources`, and `classroom.feed_sync_logs`.
   3. [dashboard.sql](../server/dashboard.sql) — creates indicator views, `classroom.c2_listings`, `classroom.feed_events`, `classroom.feed_days`, and the `dashboard_sync` trigger.
2. In Supabase, open **Connect → Session pooler** (port **`5432`**, not Transaction pooler `6543`) and set `DATABASE_URL` in your private `.env` with `?sslmode=require`:
   ```env
   DATABASE_URL=postgresql://postgres.<project-ref>:<password>@<pooler-host>:5432/postgres?sslmode=require
   ```
   *(For shared quota alone without feeds, stop here and restart the app.)*
3. Keep `ENABLE_LIVE=local` and set `ENABLE_FEEDS=1` in `.env`. Add `ABUSECH_AUTH_KEY` to also import ThreatFox, MalwareBazaar, and URLhaus.
4. Start the app with `npm run dev` (open `http://127.0.0.1:8343/dashboard`) or `npm start` (open `http://127.0.0.1:8341/dashboard`).

> **Windows note:** If Windows Application Control blocks `psycopg_binary`, ProbeSafe automatically uses its pure-Python `pg8000` compatibility layer (`server/pgcompat.py`).

Keep the service running for scheduled updates. The importer checks for due feeds every 15 minutes and retries failed imports after an hour. To sync manually, run `.venv\Scripts\python.exe -m server.feeds` on Windows or `.venv/bin/python -m server.feeds` on macOS and Linux. Add `--github-only` to sync just the three keyless feeds (`Criminal IP C2 Daily`, `IPsum`, `HaGeZi TIF Mini`), or `--criminal-ip-only` for C2 listings only.

## Sources

| Source | Imported scope | Refresh |
|---|---|---|
| [ThreatFox](https://threatfox.abuse.ch/api/) | Recent seven-day domain and SHA-256 records | 6 hours |
| [MalwareBazaar](https://bazaar.abuse.ch/export/) | Recent hash CSV with signature and observation time | 6 hours |
| [URLhaus](https://urlhaus.abuse.ch/api/) | Exact entries in the host file, context only | 6 hours |
| [IPsum](https://github.com/stamparm/ipsum) | Level 3 public addresses, context only | Daily |
| [Criminal IP C2 Daily](https://github.com/criminalip/C2-Daily-Feed) | Last 30 complete daily samples, latest listing per exact IP, context only | Daily |
| [HaGeZi TIF Mini](https://github.com/hagezi/dns-blocklists) | Exact domain matches, context only | Daily |

A feed becomes unavailable after two missed refresh windows. A missing match cannot establish safety. The importer downloads metadata only. Keep the data private and check each source’s terms before sharing.

## Explore records

The dashboard refreshes once a minute while visible and opens on the last 24 hours. Use the UTC calendar to review up to seven UTC days. The timeline counts all source records, including entries with only an import time. **Export page** saves the current page of up to 12 records as CSV.

Open a record to see matching feeds, source confidence, and [Criminal IP ratings](https://www.criminalip.io/knowledge-hub/notice/3926) when available. **Open in checker** sends one live lookup to the configured providers and uses the normal daily quota.

The three- and seven-day charts compare consecutive Criminal IP publications. Rankings include repeat appearances. The 3D globe places up to 24 countries using [country reference coordinates](https://developers.google.com/public-data/docs/canonical/countries_csv) and a Natural Earth land mask. Pins represent countries, never individual devices.

## Storage and troubleshooting

All `classroom` tables have Row-Level Security (RLS) enabled with `public`, `anon`, and `authenticated` privileges revoked. Each successful import updates daily totals and retains one event per source, indicator, and evidence day for seven UTC days. Check `classroom.feed_sync_logs` for import totals and failures over the last 30 days.

Each feed is limited to 24 MB and 200,000 eligible records. The importer rejects snapshots that lose more than 75% of the previous records or exceed its 350 MB database size guard. Your database provider’s storage limit also applies.
