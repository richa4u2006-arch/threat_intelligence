# TrustIssues

Check a domain, URL, public IP address or SHA-256 hash against existing reputation reports. For URLs, TrustIssues checks the host without opening the link.

[Open TrustIssues](https://ti.shubhamrawat.me) · [Download ZIP](https://github.com/shubhamrawat-gh/Trust-Issues/archive/refs/heads/main.zip) · [Optional dashboard setup](docs/FEEDS.md)

## Run locally

Install **Node.js 22+** and **Python 3.11+** with `pip` and `venv`. No database is required.

```sh
git clone https://github.com/shubhamrawat-gh/Trust-Issues.git
cd Trust-Issues
npm run setup
```

If you downloaded the ZIP, extract it and run `npm run setup` inside the project folder. Setup installs dependencies and creates `.env` from [the template](.env.example).

1. Add your key to `VIRUSTOTAL_API_KEY` in `.env`. VirusTotal covers all four input types. Leave the other settings at their defaults.
2. Run `npm start` or double-click `Start-TrustIssues.cmd` on Windows.
3. Open [localhost:8341](http://127.0.0.1:8341), enter a value and press **Check**. Choose **Get report** to save a PDF.

Keep `.env` private. Restart the app after editing it. The default local limit is 40 checks per day. Restarting resets the local counter.

## Read a result

The score helps you decide what to review first. The separate **Provider vote** shows **Unknown** when fewer than three providers give a verdict. A quarantine tag means review only. TrustIssues never blocks anything or saves a history of your checks.

## Check a list

**Bulk check** reads CSV, TXT and LOG files up to 1 MB. Use one value per line or a CSV with an `Indicator` column. **Extract IOCs** finds indicators in pasted text. Files and raw text stay in your browser. Only selected values go to the server.

- **Extended check** runs up to 10 live lookups against your quota.
- **Check database** compares up to 500 values against [locally configured feeds](docs/FEEDS.md).
- **Export CSV** saves selected values or filtered results.

<details>
<summary>Additional providers</summary>

| Optional key | Adds |
| --- | --- |
| `ABUSECH_AUTH_KEY` | ThreatFox domains and MalwareBazaar hashes |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Safe Browsing homepage checks |
| `ABUSEIPDB_API_KEY` | IP abuse reports |
| `IPINFO_TOKEN` | Network and country context |
| `OTX_KEY` | AlienVault OTX mentions |

</details>

<details>
<summary>Development and tests</summary>

Run `npm run dev` for [the app on port 8343](http://127.0.0.1:8343) and the API on port 8342. Press Ctrl+C to stop.

After setup, run the Python tests with `.venv\Scripts\python.exe -m pytest -q` on Windows or `.venv/bin/python -m pytest -q` on macOS and Linux.

Run the browser logic tests with Node.js 22.6+.

```sh
node --experimental-strip-types --test tests/indicators.mjs tests/timestamps.mjs
```

</details>
