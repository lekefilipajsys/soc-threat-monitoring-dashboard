# Monitor the Situation Dashboard

Professional SOC-style cybersecurity dashboard built with Python, Streamlit, SQLite, Plotly, and public threat intelligence sources.

## Screenshots

### SOC Analytics Overview

![SOC analytics overview](screenshots/analytics.png)

### Live Alert Queue

![Live alert queue](screenshots/alerts.png)

### Real Threat Intelligence Lookup

![Real threat intelligence lookup](screenshots/threat-lookup.png)

### Investigation Workflow

![Investigation workflow](screenshots/investigation.png)

## Features

- SOC-style dark analyst interface
- RSS threat monitoring from CISA, BleepingComputer, The Hacker News, and KrebsOnSecurity
- Manual `Refresh threat feeds` button that checks feeds and adds only new alerts
- Alert severity classification and smarter risk scoring
- SQLite persistence in `data/alerts.db`
- Alert workflow: `New`, `Investigating`, `Resolved`, `False Positive`
- Advanced alert assignment center with analyst workload, priority, SLA due time, recommendations, and history
- Investigation owner, disposition, action taken, and history
- Real threat lookup tab for VirusTotal, AbuseIPDB, and NVD
- NVD CVE enrichment with CVSS score, official severity, description, and affected products
- Pagination controls for large alert, lookup, audit, and history tables
- Settings page for threat feed sources and local API key configuration
- Audit logs for status changes, notes, lookups, risk updates, and report generation
- Professional exports: PDF, executive summary CSV, full alerts CSV, incident package JSON, and Markdown report
- GitHub-safe `.env.example`, `.gitignore`, theme config, license, and security policy

## Install

Install Python, VS Code, and Git on Windows:

```powershell
winget install Python.Python.3.12
winget install Microsoft.VisualStudioCode
winget install Git.Git
```

Close and reopen PowerShell after installing Python.

## Run Locally

Open PowerShell in this folder:

```powershell
cd monitor-situation-dashboard
py -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
streamlit run app.py
```

Streamlit usually opens:

```text
http://localhost:8501
```

## API Keys

If the sidebar says `local mode`, the API key is not configured yet. The app still works, but live reputation lookups start after you add keys.

Create a local `.env` file from `.env.example`:

```text
VIRUSTOTAL_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here
NVD_API_KEY=
```

VirusTotal and AbuseIPDB require free API keys. NVD works without a key in this project, but an optional NVD key can help with rate limits.

Never commit `.env`.

## Database

The app creates this file automatically:

```text
data/alerts.db
```

Main SQLite tables:

- `alerts`
- `sources`
- `users`
- `alert_notes`
- `api_lookups`
- `investigations`
- `nvd_cves`
- `audit_logs`

Database files are ignored by Git because they are local runtime data.

## Project Structure

```text
monitor-situation-dashboard/
  app.py
  requirements.txt
  README.md
  LICENSE
  SECURITY.md
  .env.example
  .gitignore
  .streamlit/
    config.toml
  screenshots/
    analytics.png
    alerts.png
    threat-lookup.png
    investigation.png
  data/
    .gitkeep
```

## GitHub Checklist

Before pushing:

- Commit `app.py`, `requirements.txt`, `README.md`, `.env.example`, `.gitignore`, `.streamlit/config.toml`, `LICENSE`, `SECURITY.md`
- Commit `screenshots/` so the README images load on GitHub
- Do not commit `.env`
- Do not commit `.venv`
- Do not commit `data/alerts.db`
- Do not commit logs or cache folders

## Defensive Use Only

This dashboard is for defensive monitoring, enrichment, triage, reporting, and cybersecurity portfolio demonstration.
