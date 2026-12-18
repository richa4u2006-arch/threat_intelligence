# Local feeds and dashboard

[TrustIssues](../README.md) works with provider keys alone. Add Supabase PostgreSQL for a shared quota, bulk database checks or the local dashboard.

## Setup

1. Run [setup.sql](../server/setup.sql) in the Supabase SQL editor.
2. Set `DATABASE_URL` in your private `.env` to the session pooler URI with `sslmode=require`. For a shared quota alone, restart the app and stop here.
3. For feeds, run [feeds.sql](../server/feeds.sql) followed by [dashboard.sql](../server/dashboard.sql). If you already use feeds, apply the latest dashboard script before starting this version.
4. Keep `ENABLE_LIVE=local` and set `ENABLE_FEEDS=1`. Add `ABUSECH_AUTH_KEY` for ThreatFox, MalwareBazaar and URLhaus.
5. Restart with `npm start` and open the [dashboard](http://127.0.0.1:8341/dashboard). With `npm run dev`, use [port 8343](http://127.0.0.1:8343/dashboard).

Keep the service running for scheduled updates. The importer checks for due feeds every 15 minutes and retries failed imports after an hour. To check manually, run `.venv\Scripts\python.exe -m server.feeds` on Windows or `.venv/bin/python -m server.feeds` on macOS and Linux. Add `--github-only` to check just the three daily feeds.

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

The dashboard refreshes once a minute while visible. It opens on the last 24 hours. Use the calendar to review up to seven UTC days. Earlier dates may be incomplete after setup. The timeline counts all source records, including entries with only an import time. **Export page** saves the current page of up to 12 records.

Open a record to see matching feeds, source confidence and [Criminal IP ratings](https://www.criminalip.io/knowledge-hub/notice/3926) when available. **Open in checker** sends one live lookup to the listed providers and uses the normal quota.

The three- and seven-day charts compare consecutive Criminal IP publications. Rankings include repeat appearances. The globe places up to 24 countries using [country reference coordinates](https://developers.google.com/public-data/docs/canonical/countries_csv) and a Natural Earth land mask. Pins represent countries, never individual devices.

## Storage and troubleshooting

The private tables store public feed metadata, quota counts and sync logs. Each successful import updates daily totals and retains one event per source, indicator and evidence day for seven UTC days. Check `classroom.feed_sync_logs` for import totals and failures over the last 30 days.

Each feed is limited to 24 MB and 200,000 eligible records. The importer rejects snapshots that lose more than 75% of the previous records or exceed its 350 MB database size guard. Your database provider’s storage limit also applies.
