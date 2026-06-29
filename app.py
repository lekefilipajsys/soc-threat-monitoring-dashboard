from __future__ import annotations

import os
import re
import hashlib
import base64
import json
import textwrap
import ipaddress
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import feedparser
import pandas as pd
import plotly.express as px
import requests
import streamlit as st
from dotenv import load_dotenv
from streamlit_autorefresh import st_autorefresh


load_dotenv()

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "alerts.db"

RSS_FEEDS = {
    "CISA Advisories": "https://www.cisa.gov/news-events/cybersecurity-advisories.xml",
    "The Hacker News": "https://feeds.feedburner.com/TheHackersNews",
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "KrebsOnSecurity": "https://krebsonsecurity.com/feed/",
}

SAMPLE_SOURCE_URLS = {
    "Threat Intel": "sample://threat-intel",
    "Security News": "sample://security-news",
    "SOC Telemetry": "sample://soc-telemetry",
}

SAMPLE_INCIDENTS = [
    {
        "title": "Critical VPN vulnerability actively exploited",
        "source": "CISA Advisories",
        "severity": "Critical",
        "category": "Vulnerability",
        "country": "United States",
        "lat": 38.9,
        "lon": -77.0,
        "risk": 96,
        "published": "2026-06-27 09:30",
        "link": "https://www.cisa.gov/news-events/cybersecurity-advisories",
        "summary": "Emergency patching recommended for internet-facing VPN appliances.",
    },
    {
        "title": "Ransomware campaign targets health providers",
        "source": "Threat Intel",
        "severity": "High",
        "category": "Ransomware",
        "country": "Germany",
        "lat": 52.5,
        "lon": 13.4,
        "risk": 84,
        "published": "2026-06-26 14:15",
        "link": "https://www.cisa.gov/stopransomware",
        "summary": "Observed phishing lures and malicious attachments against hospitals.",
    },
    {
        "title": "Credential phishing wave abuses cloud storage links",
        "source": "Security News",
        "severity": "Medium",
        "category": "Phishing",
        "country": "United Kingdom",
        "lat": 51.5,
        "lon": -0.1,
        "risk": 61,
        "published": "2026-06-25 18:40",
        "link": "https://www.ncsc.gov.uk/collection/phishing-scams",
        "summary": "Users are redirected through legitimate file-sharing pages.",
    },
    {
        "title": "Suspicious brute force activity against SSH",
        "source": "SOC Telemetry",
        "severity": "Low",
        "category": "Reconnaissance",
        "country": "Netherlands",
        "lat": 52.4,
        "lon": 4.9,
        "risk": 35,
        "published": "2026-06-24 07:10",
        "link": "https://attack.mitre.org/techniques/T1110/",
        "summary": "Repeated authentication failures from rotating IP ranges.",
    },
]

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_SCORE = {
    "Critical": 95,
    "High": 80,
    "Medium": 55,
    "Low": 30,
    "Info": 10,
}
STATUS_ORDER = ["New", "Investigating", "Resolved", "False Positive"]
SEVERITY_COLORS = {
    "Critical": "#ff4d5e",
    "High": "#ff9f43",
    "Medium": "#ffd166",
    "Low": "#35d07f",
    "Info": "#49a7ff",
}
STATUS_COLORS = {
    "New": "#49a7ff",
    "Investigating": "#ffd166",
    "Resolved": "#35d07f",
    "False Positive": "#a8b3cf",
}
SOURCE_RELIABILITY = {
    "CISA Advisories": 1.0,
    "KrebsOnSecurity": 0.9,
    "BleepingComputer": 0.85,
    "The Hacker News": 0.8,
    "SOC Telemetry": 0.75,
    "Threat Intel": 0.7,
    "Security News": 0.65,
}
KEYWORD_RISK = {
    "actively exploited": 18,
    "zero-day": 18,
    "ransomware": 16,
    "remote code execution": 15,
    "exploit": 12,
    "breach": 10,
    "malware": 10,
    "backdoor": 10,
    "critical": 9,
    "cve": 8,
    "vulnerability": 7,
    "credential": 6,
    "phishing": 6,
    "patch": 4,
}
CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


def ensure_columns(conn: sqlite3.Connection, table: str, columns: dict[str, str]) -> None:
    existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    for column, definition in columns.items():
        if column not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {definition}")


def init_database() -> None:
    DATA_DIR.mkdir(exist_ok=True)
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                source TEXT NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                country TEXT NOT NULL,
                lat REAL,
                lon REAL,
                risk INTEGER NOT NULL,
                published TEXT NOT NULL,
                link TEXT NOT NULL,
                summary TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'New',
                assigned_to TEXT NOT NULL DEFAULT '',
                status_updated_at TEXT,
                source_reliability REAL NOT NULL DEFAULT 0.5,
                cvss_score REAL,
                api_risk_delta INTEGER NOT NULL DEFAULT 0,
                risk_factors TEXT NOT NULL DEFAULT ''
            )
            """
        )
        ensure_columns(
            conn,
            "alerts",
            {
                "status": "status TEXT NOT NULL DEFAULT 'New'",
                "assigned_to": "assigned_to TEXT NOT NULL DEFAULT ''",
                "status_updated_at": "status_updated_at TEXT",
                "source_reliability": "source_reliability REAL NOT NULL DEFAULT 0.5",
                "cvss_score": "cvss_score REAL",
                "api_risk_delta": "api_risk_delta INTEGER NOT NULL DEFAULT 0",
                "risk_factors": "risk_factors TEXT NOT NULL DEFAULT ''",
            },
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sources (
                name TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                source_type TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                last_seen TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_notes (
                note_id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                note TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(alert_id) REFERENCES alerts(alert_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS api_lookups (
                lookup_id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                indicator_type TEXT NOT NULL,
                indicator_value TEXT NOT NULL,
                status TEXT NOT NULL,
                result_summary TEXT NOT NULL,
                created_at TEXT NOT NULL,
                raw_response TEXT NOT NULL DEFAULT '',
                risk_delta INTEGER NOT NULL DEFAULT 0,
                reputation_score INTEGER,
                updated_at TEXT
            )
            """
        )
        ensure_columns(
            conn,
            "api_lookups",
            {
                "raw_response": "raw_response TEXT NOT NULL DEFAULT ''",
                "risk_delta": "risk_delta INTEGER NOT NULL DEFAULT 0",
                "reputation_score": "reputation_score INTEGER",
                "updated_at": "updated_at TEXT",
            },
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS nvd_cves (
                cve_id TEXT PRIMARY KEY,
                cvss_score REAL,
                official_severity TEXT NOT NULL,
                description TEXT NOT NULL,
                affected_products TEXT NOT NULL,
                published TEXT,
                last_modified TEXT,
                raw_response TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                entity_type TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                field_name TEXT NOT NULL,
                old_value TEXT NOT NULL,
                new_value TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS investigations (
                investigation_id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                status TEXT NOT NULL,
                owner TEXT NOT NULL,
                disposition TEXT NOT NULL,
                action_taken TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY(alert_id) REFERENCES alerts(alert_id)
            )
            """
        )
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_published ON alerts(published)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_notes_alert_id ON alert_notes(alert_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_investigations_alert_id ON investigations(alert_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_logs(entity_type, entity_id)")
        seed_database(conn)


def seed_database(conn: sqlite3.Connection) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    conn.execute(
        """
        INSERT INTO users (username, display_name, role, created_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(username) DO NOTHING
        """,
        ("admin", "SOC Analyst", "admin", now),
    )

    for name, url in RSS_FEEDS.items():
        conn.execute(
            """
            INSERT INTO sources (name, url, source_type, enabled, last_seen)
            VALUES (?, ?, ?, 1, NULL)
            ON CONFLICT(name) DO UPDATE SET
                url = excluded.url,
                source_type = excluded.source_type,
                enabled = excluded.enabled
            """,
            (name, url, "rss"),
        )

    for name, url in SAMPLE_SOURCE_URLS.items():
        conn.execute(
            """
            INSERT INTO sources (name, url, source_type, enabled, last_seen)
            VALUES (?, ?, ?, 1, NULL)
            ON CONFLICT(name) DO UPDATE SET
                url = excluded.url,
                source_type = excluded.source_type
            """,
            (name, url, "sample"),
        )


def clamp_score(value: float) -> int:
    return max(0, min(100, int(round(value))))


def extract_cves(text: str) -> list[str]:
    return sorted({match.upper() for match in CVE_PATTERN.findall(text or "")})


def calculate_risk_score(item: dict) -> tuple[int, dict]:
    severity = str(item.get("severity", "Info"))
    source = str(item.get("source", "Unknown"))
    text = f"{item.get('title', '')} {item.get('summary', '')}".lower()
    source_reliability = SOURCE_RELIABILITY.get(source, 0.5)
    cvss_score = item.get("cvss_score")
    api_risk_delta = int(item.get("api_risk_delta") or 0)

    keyword_hits = {
        keyword: weight
        for keyword, weight in KEYWORD_RISK.items()
        if keyword in text
    }
    keyword_score = min(28, sum(keyword_hits.values()))
    reliability_score = source_reliability * 12
    cvss_score_value = 0

    if cvss_score not in (None, ""):
        try:
            cvss_score_value = min(25, float(cvss_score) * 2.5)
        except (TypeError, ValueError):
            cvss_score_value = 0

    score = (
        SEVERITY_SCORE.get(severity, 10) * 0.55
        + reliability_score
        + keyword_score
        + cvss_score_value
        + api_risk_delta
    )
    factors = {
        "severity": severity,
        "source_reliability": round(source_reliability, 2),
        "keyword_hits": keyword_hits,
        "cvss_score": cvss_score,
        "api_risk_delta": api_risk_delta,
        "cves": extract_cves(text),
    }
    return clamp_score(score), factors


def make_alert_id(item: dict) -> str:
    raw = "|".join(
        [
            str(item.get("source", "")),
            str(item.get("title", "")),
            str(item.get("published", "")),
            str(item.get("link", "")),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def save_alerts(items: Iterable[dict]) -> int:
    init_database()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    rows = []
    seen_sources = set()

    for item in items:
        seen_sources.add(item.get("source", "Unknown"))
        risk_score, risk_factors = calculate_risk_score(item)
        rows.append(
            (
                make_alert_id(item),
                item.get("title", "Untitled alert"),
                item.get("source", "Unknown"),
                item.get("severity", "Info"),
                item.get("category", "General"),
                item.get("country", "Global"),
                item.get("lat"),
                item.get("lon"),
                risk_score,
                item.get("published", now[:16]),
                item.get("link", ""),
                item.get("summary", ""),
                now,
                now,
                "New",
                "",
                now,
                SOURCE_RELIABILITY.get(item.get("source", "Unknown"), 0.5),
                item.get("cvss_score"),
                int(item.get("api_risk_delta") or 0),
                json.dumps(risk_factors, sort_keys=True),
            )
        )

    if not rows:
        return 0

    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.executemany(
            """
            INSERT INTO alerts (
                alert_id, title, source, severity, category, country, lat, lon,
                risk, published, link, summary, first_seen, last_seen,
                status, assigned_to, status_updated_at, source_reliability,
                cvss_score, api_risk_delta, risk_factors
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(alert_id) DO UPDATE SET
                severity = excluded.severity,
                category = excluded.category,
                country = excluded.country,
                lat = excluded.lat,
                lon = excluded.lon,
                summary = excluded.summary,
                last_seen = excluded.last_seen,
                source_reliability = excluded.source_reliability
            """,
            rows,
        )
        for source in seen_sources:
            conn.execute("UPDATE sources SET last_seen = ? WHERE name = ?", (now, source))
    return len(rows)


def count_alerts() -> int:
    init_database()
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        return int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])


def load_alerts() -> list[dict]:
    init_database()
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT alert_id, title, source, severity, category, country, lat, lon,
                   risk, published, link, summary, first_seen, last_seen,
                   status, assigned_to, status_updated_at, source_reliability,
                   cvss_score, api_risk_delta, risk_factors
            FROM alerts
            ORDER BY published DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def load_sources() -> list[dict]:
    init_database()
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT name, url, source_type, enabled, last_seen
            FROM sources
            ORDER BY source_type, name
            """
        ).fetchall()
    return [dict(row) for row in rows]


def load_users() -> list[dict]:
    init_database()
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT username, display_name, role, created_at
            FROM users
            ORDER BY created_at
            """
        ).fetchall()
    return [dict(row) for row in rows]


def log_audit(
    action: str,
    entity_type: str,
    entity_id: str,
    field_name: str,
    old_value: object,
    new_value: object,
    actor: str = "SOC Analyst",
) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute(
            """
            INSERT INTO audit_logs (
                actor, action, entity_type, entity_id, field_name,
                old_value, new_value, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                actor,
                action,
                entity_type,
                entity_id,
                field_name,
                str(old_value or ""),
                str(new_value or ""),
                now,
            ),
        )


def load_audit_logs(limit: int = 200) -> list[dict]:
    init_database()
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT actor, action, entity_type, entity_id, field_name,
                   old_value, new_value, created_at
            FROM audit_logs
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def load_notes() -> list[dict]:
    init_database()
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT n.note_id, n.alert_id, a.title, a.severity, a.source, n.note, n.created_at
            FROM alert_notes n
            JOIN alerts a ON a.alert_id = n.alert_id
            ORDER BY n.created_at DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def add_note(alert_id: str, note: str) -> None:
    init_database()
    cleaned = clean_text(note)
    if not cleaned:
        return

    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute(
            """
            INSERT INTO alert_notes (alert_id, note, created_at)
            VALUES (?, ?, ?)
            """,
            (alert_id, cleaned, now),
        )
    log_audit("note_created", "alert", alert_id, "note", "", cleaned)


def load_investigations() -> list[dict]:
    init_database()
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT i.investigation_id, i.alert_id, a.title, a.severity, a.source,
                   i.status, i.owner, i.disposition, i.action_taken, i.created_at
            FROM investigations i
            JOIN alerts a ON a.alert_id = i.alert_id
            ORDER BY i.created_at DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def update_investigation(
    alert_id: str,
    status: str,
    owner: str,
    disposition: str,
    action_taken: str,
) -> None:
    init_database()
    if status not in STATUS_ORDER:
        raise ValueError(f"Unsupported status: {status}")

    cleaned_owner = clean_text(owner) or "SOC Analyst"
    cleaned_disposition = clean_text(disposition) or "Unreviewed"
    cleaned_action = clean_text(action_taken) or "Status updated."
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.row_factory = sqlite3.Row
        current = conn.execute(
            "SELECT status, assigned_to FROM alerts WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
        old_status = current["status"] if current else ""
        old_owner = current["assigned_to"] if current else ""
        conn.execute(
            """
            UPDATE alerts
            SET status = ?, assigned_to = ?, status_updated_at = ?
            WHERE alert_id = ?
            """,
            (status, cleaned_owner, now, alert_id),
        )
        conn.execute(
            """
            INSERT INTO investigations (
                alert_id, status, owner, disposition, action_taken, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (alert_id, status, cleaned_owner, cleaned_disposition, cleaned_action, now),
        )
    log_audit("status_changed", "alert", alert_id, "status", old_status, status, cleaned_owner)
    if old_owner != cleaned_owner:
        log_audit("owner_changed", "alert", alert_id, "assigned_to", old_owner, cleaned_owner, cleaned_owner)
    log_audit("investigation_update", "alert", alert_id, "action_taken", "", cleaned_action, cleaned_owner)


def load_api_lookups() -> list[dict]:
    init_database()
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT provider, indicator_type, indicator_value, status, result_summary,
                   risk_delta, reputation_score, created_at, updated_at
            FROM api_lookups
            ORDER BY created_at DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def record_api_lookup(
    provider: str,
    indicator_type: str,
    indicator_value: str,
    result_summary: str,
    status: str = "recorded",
    raw_response: object | None = None,
    risk_delta: int = 0,
    reputation_score: int | None = None,
) -> None:
    init_database()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    raw = f"{provider}|{indicator_type}|{indicator_value}|{now}"
    lookup_id = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    raw_text = json.dumps(raw_response or {}, sort_keys=True)[:12000]

    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute(
            """
            INSERT INTO api_lookups (
                lookup_id, provider, indicator_type, indicator_value,
                status, result_summary, created_at, raw_response,
                risk_delta, reputation_score, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                lookup_id,
                provider,
                indicator_type,
                indicator_value.strip(),
                status,
                clean_text(result_summary) or "Manual lookup recorded.",
                now,
                raw_text,
                int(risk_delta or 0),
                reputation_score,
                now,
            ),
        )
    log_audit("api_lookup", "indicator", indicator_value, provider, "", result_summary, "SOC Analyst")


def update_matching_alert_risk(
    indicator_value: str,
    risk_delta: int,
    cvss_score: float | None = None,
    reason: str = "api_lookup",
) -> int:
    indicator = indicator_value.strip()
    if not indicator:
        return 0

    like_value = f"%{indicator.lower()}%"
    updated = 0
    audit_entries = []

    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT *
            FROM alerts
            WHERE lower(title) LIKE ?
               OR lower(summary) LIKE ?
               OR lower(link) LIKE ?
            """,
            (like_value, like_value, like_value),
        ).fetchall()

        for row in rows:
            item = dict(row)
            old_risk = int(item.get("risk") or 0)
            item["api_risk_delta"] = max(int(item.get("api_risk_delta") or 0), int(risk_delta or 0))
            if cvss_score is not None:
                existing_cvss = item.get("cvss_score")
                try:
                    item["cvss_score"] = max(float(existing_cvss or 0), float(cvss_score))
                except (TypeError, ValueError):
                    item["cvss_score"] = float(cvss_score)

            new_risk, factors = calculate_risk_score(item)
            conn.execute(
                """
                UPDATE alerts
                SET risk = ?, api_risk_delta = ?, cvss_score = ?, risk_factors = ?
                WHERE alert_id = ?
                """,
                (
                    new_risk,
                    item["api_risk_delta"],
                    item.get("cvss_score"),
                    json.dumps(factors, sort_keys=True),
                    item["alert_id"],
                ),
            )
            if new_risk != old_risk:
                audit_entries.append((item["alert_id"], old_risk, new_risk))
            updated += 1

    for alert_id, old_risk, new_risk in audit_entries:
        log_audit("risk_updated", "alert", alert_id, reason, old_risk, new_risk)

    return updated


def virustotal_endpoint(indicator_type: str, indicator_value: str) -> str:
    value = indicator_value.strip()
    if indicator_type == "IP":
        return f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
    if indicator_type == "Domain":
        return f"https://www.virustotal.com/api/v3/domains/{value}"
    if indicator_type == "URL":
        encoded = base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii").rstrip("=")
        return f"https://www.virustotal.com/api/v3/urls/{encoded}"
    if indicator_type == "Hash":
        return f"https://www.virustotal.com/api/v3/files/{value}"
    raise ValueError("VirusTotal supports IP, Domain, URL, and Hash lookups.")


def run_virustotal_lookup(indicator_type: str, indicator_value: str) -> dict:
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        summary = "VirusTotal API key is missing. Add VIRUSTOTAL_API_KEY to .env."
        record_api_lookup("VirusTotal", indicator_type, indicator_value, summary, status="missing_api_key")
        return {"status": "missing_api_key", "summary": summary, "risk_delta": 0}

    try:
        endpoint = virustotal_endpoint(indicator_type, indicator_value)
        response = requests.get(endpoint, headers={"x-apikey": api_key}, timeout=15)
        payload = response.json() if response.content else {}
    except (requests.RequestException, ValueError) as exc:
        summary = f"VirusTotal lookup failed: {exc}"
        record_api_lookup("VirusTotal", indicator_type, indicator_value, summary, status="error")
        return {"status": "error", "summary": summary, "risk_delta": 0}

    attributes = payload.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0) or 0)
    suspicious = int(stats.get("suspicious", 0) or 0)
    harmless = int(stats.get("harmless", 0) or 0)
    reputation = attributes.get("reputation")
    risk_delta = min(40, malicious * 6 + suspicious * 3 + (8 if isinstance(reputation, int) and reputation < 0 else 0))
    status = "ok" if response.ok else f"http_{response.status_code}"
    summary = (
        f"VirusTotal {indicator_type}: malicious={malicious}, suspicious={suspicious}, "
        f"harmless={harmless}, reputation={reputation}"
    )
    record_api_lookup(
        "VirusTotal",
        indicator_type,
        indicator_value,
        summary,
        status=status,
        raw_response=payload,
        risk_delta=risk_delta,
        reputation_score=reputation if isinstance(reputation, int) else None,
    )
    updated = update_matching_alert_risk(indicator_value, risk_delta, reason="virustotal")
    return {"status": status, "summary": summary, "risk_delta": risk_delta, "updated_alerts": updated}


def run_abuseipdb_lookup(indicator_type: str, indicator_value: str) -> dict:
    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if indicator_type != "IP":
        summary = "AbuseIPDB supports IP lookups only."
        record_api_lookup("AbuseIPDB", indicator_type, indicator_value, summary, status="unsupported")
        return {"status": "unsupported", "summary": summary, "risk_delta": 0}

    try:
        ipaddress.ip_address(indicator_value.strip())
    except ValueError:
        summary = "Invalid IP address."
        record_api_lookup("AbuseIPDB", indicator_type, indicator_value, summary, status="invalid_input")
        return {"status": "invalid_input", "summary": summary, "risk_delta": 0}

    if not api_key:
        summary = "AbuseIPDB API key is missing. Add ABUSEIPDB_API_KEY to .env."
        record_api_lookup("AbuseIPDB", indicator_type, indicator_value, summary, status="missing_api_key")
        return {"status": "missing_api_key", "summary": summary, "risk_delta": 0}

    try:
        response = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": indicator_value.strip(), "maxAgeInDays": 90, "verbose": ""},
            timeout=15,
        )
        payload = response.json() if response.content else {}
    except requests.RequestException as exc:
        summary = f"AbuseIPDB lookup failed: {exc}"
        record_api_lookup("AbuseIPDB", indicator_type, indicator_value, summary, status="error")
        return {"status": "error", "summary": summary, "risk_delta": 0}

    data = payload.get("data", {})
    abuse_score = int(data.get("abuseConfidenceScore", 0) or 0)
    total_reports = int(data.get("totalReports", 0) or 0)
    country = data.get("countryCode", "Unknown")
    isp = data.get("isp", "Unknown")
    risk_delta = min(40, round(abuse_score * 0.35) + min(10, total_reports // 10))
    status = "ok" if response.ok else f"http_{response.status_code}"
    summary = (
        f"AbuseIPDB IP: abuse_score={abuse_score}, total_reports={total_reports}, "
        f"country={country}, isp={isp}"
    )
    record_api_lookup(
        "AbuseIPDB",
        indicator_type,
        indicator_value,
        summary,
        status=status,
        raw_response=payload,
        risk_delta=risk_delta,
        reputation_score=abuse_score,
    )
    updated = update_matching_alert_risk(indicator_value, risk_delta, reason="abuseipdb")
    return {"status": status, "summary": summary, "risk_delta": risk_delta, "updated_alerts": updated}


def parse_nvd_metrics(cve: dict) -> tuple[float | None, str]:
    metrics = cve.get("metrics", {})
    for key in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData", {})
            score = data.get("baseScore")
            severity = entries[0].get("cvssData", {}).get("baseSeverity") or entries[0].get("baseSeverity") or "Unknown"
            return (float(score) if score is not None else None), severity
    return None, "Unknown"


def extract_affected_products(cve: dict) -> str:
    products: list[str] = []
    for config in cve.get("configurations", []) or []:
        for node in config.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                criteria = match.get("criteria")
                if criteria:
                    products.append(criteria)
    return "; ".join(products[:8]) if products else "Not listed"


def save_nvd_cve(cve_id: str, payload: dict, result: dict) -> None:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.execute(
            """
            INSERT INTO nvd_cves (
                cve_id, cvss_score, official_severity, description,
                affected_products, published, last_modified, raw_response,
                created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cve_id) DO UPDATE SET
                cvss_score = excluded.cvss_score,
                official_severity = excluded.official_severity,
                description = excluded.description,
                affected_products = excluded.affected_products,
                published = excluded.published,
                last_modified = excluded.last_modified,
                raw_response = excluded.raw_response,
                updated_at = excluded.updated_at
            """,
            (
                cve_id,
                result.get("cvss_score"),
                result.get("official_severity", "Unknown"),
                result.get("description", ""),
                result.get("affected_products", "Not listed"),
                result.get("published"),
                result.get("last_modified"),
                json.dumps(payload, sort_keys=True)[:16000],
                now,
                now,
            ),
        )


def load_nvd_cves() -> list[dict]:
    init_database()
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT cve_id, cvss_score, official_severity, description,
                   affected_products, published, last_modified, updated_at
            FROM nvd_cves
            ORDER BY updated_at DESC
            """
        ).fetchall()
    return [dict(row) for row in rows]


def run_nvd_lookup(cve_id: str) -> dict:
    normalized = cve_id.strip().upper()
    if not CVE_PATTERN.fullmatch(normalized):
        summary = "Invalid CVE format. Use CVE-YYYY-NNNN."
        record_api_lookup("NVD", "CVE", cve_id, summary, status="invalid_input")
        return {"status": "invalid_input", "summary": summary, "risk_delta": 0}

    try:
        headers = {}
        nvd_key = os.getenv("NVD_API_KEY", "").strip()
        if nvd_key:
            headers["apiKey"] = nvd_key
        response = requests.get(
            "https://services.nvd.nist.gov/rest/json/cves/2.0",
            headers=headers,
            params={"cveId": normalized},
            timeout=18,
        )
        payload = response.json() if response.content else {}
    except requests.RequestException as exc:
        summary = f"NVD lookup failed: {exc}"
        record_api_lookup("NVD", "CVE", normalized, summary, status="error")
        return {"status": "error", "summary": summary, "risk_delta": 0}

    vulnerabilities = payload.get("vulnerabilities", [])
    if not vulnerabilities:
        summary = f"NVD returned no record for {normalized}."
        record_api_lookup("NVD", "CVE", normalized, summary, status="not_found", raw_response=payload)
        return {"status": "not_found", "summary": summary, "risk_delta": 0}

    cve = vulnerabilities[0].get("cve", {})
    descriptions = cve.get("descriptions", [])
    description = next((item.get("value", "") for item in descriptions if item.get("lang") == "en"), "")
    cvss_score, official_severity = parse_nvd_metrics(cve)
    affected_products = extract_affected_products(cve)
    risk_delta = 0
    if cvss_score is not None:
        if cvss_score >= 9:
            risk_delta = 25
        elif cvss_score >= 7:
            risk_delta = 18
        elif cvss_score >= 4:
            risk_delta = 10
        else:
            risk_delta = 4

    result = {
        "cve_id": normalized,
        "cvss_score": cvss_score,
        "official_severity": official_severity,
        "description": description,
        "affected_products": affected_products,
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
    }
    save_nvd_cve(normalized, payload, result)
    summary = f"NVD {normalized}: CVSS={cvss_score}, severity={official_severity}"
    record_api_lookup(
        "NVD",
        "CVE",
        normalized,
        summary,
        status="ok" if response.ok else f"http_{response.status_code}",
        raw_response=payload,
        risk_delta=risk_delta,
        reputation_score=int(round(cvss_score * 10)) if cvss_score is not None else None,
    )
    updated = update_matching_alert_risk(normalized, risk_delta, cvss_score=cvss_score, reason="nvd_cvss")
    log_audit("nvd_enrichment", "cve", normalized, "cvss_score", "", cvss_score)
    return {**result, "status": "ok", "summary": summary, "risk_delta": risk_delta, "updated_alerts": updated}


def run_threat_lookup(provider: str, indicator_type: str, indicator_value: str) -> dict:
    if provider == "VirusTotal":
        return run_virustotal_lookup(indicator_type, indicator_value)
    if provider == "AbuseIPDB":
        return run_abuseipdb_lookup(indicator_type, indicator_value)
    if provider == "NVD":
        return run_nvd_lookup(indicator_value)
    summary = "Manual provider selected; no external lookup was executed."
    record_api_lookup(provider, indicator_type, indicator_value, summary, status="manual")
    return {"status": "manual", "summary": summary, "risk_delta": 0}


def recalculate_all_alert_risks() -> int:
    init_database()
    updated = 0
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM alerts").fetchall()
        for row in rows:
            item = dict(row)
            old_risk = int(item.get("risk") or 0)
            new_risk, factors = calculate_risk_score(item)
            conn.execute(
                """
                UPDATE alerts
                SET risk = ?, risk_factors = ?, source_reliability = ?
                WHERE alert_id = ?
                """,
                (
                    new_risk,
                    json.dumps(factors, sort_keys=True),
                    SOURCE_RELIABILITY.get(item.get("source", "Unknown"), 0.5),
                    item["alert_id"],
                ),
            )
            if new_risk != old_risk:
                updated += 1
    return updated


def pdf_safe_text(value: object) -> str:
    text = str(value or "")
    text = text.replace("\r", " ").replace("\n", " ")
    text = text.encode("latin-1", errors="replace").decode("latin-1")
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_simple_pdf(lines: list[str]) -> bytes:
    wrapped_lines: list[str] = []
    for line in lines:
        if not line:
            wrapped_lines.append("")
            continue
        wrapped_lines.extend(textwrap.wrap(str(line), width=95) or [""])

    pages = [wrapped_lines[index:index + 48] for index in range(0, len(wrapped_lines), 48)] or [[]]
    objects: list[bytes] = []
    page_refs: list[int] = []

    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"<< /Type /Pages /Kids [] /Count 0 >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")

    for page in pages:
        content_lines = ["BT", "/F1 10 Tf", "50 790 Td", "13 TL"]
        for line in page:
            content_lines.append(f"({pdf_safe_text(line)}) Tj")
            content_lines.append("T*")
        content_lines.append("ET")
        content = "\n".join(content_lines).encode("latin-1", errors="replace")
        content_obj_id = len(objects) + 1
        objects.append(b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n" + content + b"\nendstream")
        page_obj_id = len(objects) + 1
        page_refs.append(page_obj_id)
        page_obj = (
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {content_obj_id} 0 R >>"
        ).encode("ascii")
        objects.append(page_obj)

    kids = " ".join(f"{ref} 0 R" for ref in page_refs)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_refs)} >>".encode("ascii")

    output = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{index} 0 obj\n".encode("ascii"))
        output.extend(obj)
        output.extend(b"\nendobj\n")

    xref_offset = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF".encode("ascii")
    )
    return bytes(output)


def generate_report_pdf(df: pd.DataFrame) -> bytes:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    critical = df[df["severity"].astype(str) == "Critical"].copy()
    active = df[df["status"].astype(str).isin(["New", "Investigating"])].copy()
    resolved = df[df["status"].astype(str) == "Resolved"].copy()
    notes = pd.DataFrame(load_notes())
    investigations = pd.DataFrame(load_investigations())

    lines = [
        "Monitor the Situation Dashboard - SOC Report",
        f"Generated: {now}",
        "",
        f"Total alerts: {len(df)}",
        f"Critical alerts: {len(critical)}",
        f"Active investigations: {len(active)}",
        f"Resolved alerts: {len(resolved)}",
        f"Notes: {len(notes)}",
        "",
        "Critical Alerts",
    ]

    for _, row in critical.head(12).iterrows():
        lines.append(f"- [{row['severity']}] risk={row['risk']} status={row['status']} source={row['source']} title={row['title']}")

    lines.extend(["", "Active Investigations"])
    for _, row in active.head(12).iterrows():
        lines.append(f"- status={row['status']} owner={row['assigned_to'] or 'Unassigned'} risk={row['risk']} title={row['title']}")

    lines.extend(["", "Resolved Alerts"])
    for _, row in resolved.head(12).iterrows():
        lines.append(f"- risk={row['risk']} source={row['source']} title={row['title']}")

    lines.extend(["", "Recent Investigation Updates"])
    if investigations.empty:
        lines.append("- No investigation updates recorded.")
    else:
        for _, row in investigations.head(12).iterrows():
            lines.append(
                f"- {row['created_at']} {row['owner']} set {row['status']} "
                f"({row['disposition']}): {row['action_taken']}"
            )

    lines.extend(["", "Recent Notes"])
    if notes.empty:
        lines.append("- No notes recorded.")
    else:
        for _, row in notes.head(12).iterrows():
            lines.append(f"- {row['created_at']} [{row['severity']}] {row['title']}: {row['note']}")

    return build_simple_pdf(lines)


def load_table_counts() -> dict[str, int]:
    init_database()
    tables = [
        "alerts",
        "sources",
        "users",
        "alert_notes",
        "api_lookups",
        "investigations",
        "nvd_cves",
        "audit_logs",
    ]
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        return {table: conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] for table in tables}


def classify_severity(text: str) -> str:
    lowered = text.lower()
    if any(word in lowered for word in ["critical", "actively exploited", "zero-day", "ransomware"]):
        return "Critical"
    if any(word in lowered for word in ["high", "exploit", "breach", "malware", "backdoor"]):
        return "High"
    if any(word in lowered for word in ["phishing", "vulnerability", "patch", "cve"]):
        return "Medium"
    if any(word in lowered for word in ["advisory", "update", "warning"]):
        return "Low"
    return "Info"


def classify_category(text: str) -> str:
    lowered = text.lower()
    patterns = {
        "Ransomware": ["ransomware", "extortion"],
        "Vulnerability": ["vulnerability", "cve", "zero-day", "patch"],
        "Phishing": ["phishing", "credential", "email"],
        "Malware": ["malware", "trojan", "backdoor", "loader"],
        "Reconnaissance": ["scan", "brute force", "ssh", "rdp"],
    }
    for category, words in patterns.items():
        if any(word in lowered for word in words):
            return category
    return "General"


def clean_text(value: str) -> str:
    value = re.sub(r"<[^>]+>", " ", value or "")
    return re.sub(r"\s+", " ", value).strip()


def parse_date(entry: object) -> datetime:
    parsed = getattr(entry, "published_parsed", None) or getattr(entry, "updated_parsed", None)
    if parsed:
        return datetime(*parsed[:6], tzinfo=timezone.utc)
    return datetime.now(timezone.utc)


@st.cache_data(ttl=900, show_spinner=False)
def fetch_feed_items(limit_per_feed: int = 8) -> list[dict]:
    items: list[dict] = []
    headers = {"User-Agent": "monitor-situation-dashboard/1.0"}

    for source, url in RSS_FEEDS.items():
        try:
            response = requests.get(url, headers=headers, timeout=8)
            response.raise_for_status()
            parsed = feedparser.parse(response.content)
        except requests.RequestException:
            continue

        for entry in parsed.entries[:limit_per_feed]:
            title = clean_text(getattr(entry, "title", "Untitled alert"))
            summary = clean_text(getattr(entry, "summary", ""))
            text = f"{title} {summary}"
            severity = classify_severity(text)
            published = parse_date(entry)
            items.append(
                {
                    "title": title,
                    "source": source,
                    "severity": severity,
                    "category": classify_category(text),
                    "country": "Global",
                    "lat": 20.0,
                    "lon": 0.0,
                    "risk": SEVERITY_SCORE[severity],
                    "published": published.strftime("%Y-%m-%d %H:%M"),
                    "link": getattr(entry, "link", url),
                    "summary": summary[:240] or "No summary available.",
                }
            )
    return items


def build_dataframe(items: Iterable[dict]) -> pd.DataFrame:
    df = pd.DataFrame(items)
    if df.empty:
        df = pd.DataFrame(SAMPLE_INCIDENTS)

    if "status" not in df.columns:
        df["status"] = "New"
    if "assigned_to" not in df.columns:
        df["assigned_to"] = ""
    if "status_updated_at" not in df.columns:
        df["status_updated_at"] = ""

    df["published_dt"] = pd.to_datetime(df["published"], errors="coerce")
    df["published_dt"] = df["published_dt"].fillna(pd.Timestamp.now())
    df["date"] = df["published_dt"].dt.date
    df["severity"] = pd.Categorical(df["severity"], categories=SEVERITY_ORDER, ordered=True)
    df["status"] = pd.Categorical(df["status"].fillna("New"), categories=STATUS_ORDER, ordered=True)
    return df.sort_values(["severity", "published_dt"], ascending=[True, False])


def metric_card(label: str, value: object, help_text: str | None = None) -> None:
    st.metric(label=label, value=value, help=help_text)


def filter_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    with st.sidebar:
        st.header("Filters")
        selected = st.multiselect(
            "Severity",
            SEVERITY_ORDER,
            default=["Critical", "High", "Medium"],
        )
        sources = st.multiselect(
            "Sources",
            sorted(df["source"].dropna().unique().tolist()),
            default=sorted(df["source"].dropna().unique().tolist()),
        )
        statuses = st.multiselect(
            "Status",
            STATUS_ORDER,
            default=STATUS_ORDER,
        )
        query = st.text_input("Search", placeholder="ransomware, CVE, phishing...")

    filtered = df[df["severity"].astype(str).isin(selected)]
    filtered = filtered[filtered["source"].isin(sources)]
    filtered = filtered[filtered["status"].astype(str).isin(statuses)]

    if query:
        mask = (
            filtered["title"].str.contains(query, case=False, na=False)
            | filtered["summary"].str.contains(query, case=False, na=False)
            | filtered["category"].str.contains(query, case=False, na=False)
        )
        filtered = filtered[mask]

    return filtered


def render_soc_theme() -> None:
    st.markdown(
        """
        <style>
        :root {
            --soc-bg: #080b10;
            --soc-panel: #111822;
            --soc-panel-2: #151f2b;
            --soc-border: #263241;
            --soc-text: #edf2f7;
            --soc-muted: #9aa8bd;
            --soc-green: #35d07f;
            --soc-cyan: #49d6ff;
            --soc-amber: #ffd166;
            --soc-red: #ff4d5e;
        }
        .stApp {
            background:
                radial-gradient(circle at top left, rgba(53, 208, 127, 0.10), transparent 28rem),
                radial-gradient(circle at top right, rgba(73, 214, 255, 0.09), transparent 24rem),
                var(--soc-bg);
            color: var(--soc-text);
        }
        [data-testid="stHeader"] {
            background: rgba(8, 11, 16, 0.80);
            border-bottom: 1px solid rgba(38, 50, 65, 0.65);
            backdrop-filter: blur(12px);
        }
        section[data-testid="stSidebar"] {
            background: #0b1017;
            border-right: 1px solid var(--soc-border);
        }
        section[data-testid="stSidebar"] * {
            color: var(--soc-text);
        }
        .block-container {
            padding-top: 2rem;
            max-width: 1480px;
        }
        h1, h2, h3 {
            color: var(--soc-text);
            letter-spacing: 0;
        }
        h1 {
            font-size: 2.25rem;
            font-weight: 760;
            margin-bottom: 0.25rem;
        }
        h2, h3 {
            font-weight: 700;
        }
        p, label, span, div {
            letter-spacing: 0;
        }
        [data-testid="stMetric"] {
            background: linear-gradient(180deg, rgba(21, 31, 43, 0.96), rgba(12, 18, 26, 0.98));
            border: 1px solid var(--soc-border);
            border-radius: 8px;
            padding: 1rem;
            box-shadow: inset 0 1px 0 rgba(255, 255, 255, 0.04);
        }
        [data-testid="stMetricLabel"] {
            color: var(--soc-muted);
            font-size: 0.78rem;
            text-transform: uppercase;
        }
        [data-testid="stMetricValue"] {
            color: var(--soc-text);
            font-weight: 780;
        }
        [data-testid="stTabs"] button {
            color: var(--soc-muted);
            background: transparent;
            border-radius: 0;
        }
        [data-testid="stTabs"] button[aria-selected="true"] {
            color: var(--soc-green);
            border-bottom-color: var(--soc-green);
        }
        .stButton > button,
        .stDownloadButton > button,
        [data-testid="baseButton-secondary"] {
            background: #15202c;
            color: var(--soc-text);
            border: 1px solid #2d3b4c;
            border-radius: 6px;
            font-weight: 650;
        }
        .stButton > button:hover,
        .stDownloadButton > button:hover {
            border-color: var(--soc-green);
            color: var(--soc-green);
        }
        div[data-testid="stDataFrame"] {
            border: 1px solid var(--soc-border);
            border-radius: 8px;
            overflow: hidden;
        }
        div[data-testid="stAlert"] {
            border-radius: 8px;
            border: 1px solid var(--soc-border);
        }
        input, textarea, [data-baseweb="select"] > div {
            background-color: #0f1620 !important;
            border-color: #263241 !important;
            color: var(--soc-text) !important;
        }
        .soc-hero {
            border: 1px solid var(--soc-border);
            border-radius: 8px;
            padding: 1rem 1.1rem;
            background: linear-gradient(135deg, rgba(17, 24, 34, 0.98), rgba(9, 13, 20, 0.98));
            margin-bottom: 1rem;
        }
        .soc-kicker {
            color: var(--soc-green);
            font-size: 0.72rem;
            font-weight: 800;
            text-transform: uppercase;
            margin-bottom: 0.35rem;
        }
        .soc-subtitle {
            color: var(--soc-muted);
            margin-top: 0.25rem;
        }
        .soc-pill-row {
            display: flex;
            flex-wrap: wrap;
            gap: 0.5rem;
            margin-top: 0.85rem;
        }
        .soc-pill {
            display: inline-flex;
            align-items: center;
            gap: 0.4rem;
            padding: 0.38rem 0.62rem;
            border-radius: 999px;
            background: rgba(21, 31, 43, 0.95);
            border: 1px solid var(--soc-border);
            color: var(--soc-text);
            font-size: 0.82rem;
            font-weight: 650;
        }
        .soc-dot {
            width: 0.54rem;
            height: 0.54rem;
            border-radius: 50%;
            background: var(--soc-muted);
        }
        .soc-dot.ok { background: var(--soc-green); }
        .soc-dot.warn { background: var(--soc-amber); }
        .soc-dot.info { background: var(--soc-cyan); }
        .soc-dot.crit { background: var(--soc-red); }
        .soc-card {
            border: 1px solid var(--soc-border);
            border-radius: 8px;
            padding: 0.95rem;
            background: rgba(17, 24, 34, 0.94);
            margin-bottom: 0.8rem;
        }
        .soc-card-title {
            color: var(--soc-text);
            font-weight: 760;
            margin-bottom: 0.25rem;
        }
        .soc-card-copy {
            color: var(--soc-muted);
            font-size: 0.9rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def integration_pill(label: str, state: str, tone: str) -> str:
    return f'<span class="soc-pill"><span class="soc-dot {tone}"></span>{label}: {state}</span>'


def apply_plot_theme(fig) -> None:
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#edf2f7"),
        title_font=dict(color="#edf2f7", size=17),
        legend=dict(font=dict(color="#edf2f7")),
        xaxis=dict(gridcolor="rgba(154,168,189,0.16)", zerolinecolor="rgba(154,168,189,0.20)"),
        yaxis=dict(gridcolor="rgba(154,168,189,0.16)", zerolinecolor="rgba(154,168,189,0.20)"),
    )


def render_header() -> None:
    st.set_page_config(
        page_title="Monitor the Situation",
        page_icon="shield",
        layout="wide",
    )
    render_soc_theme()
    st_autorefresh(interval=15 * 60 * 1000, key="feed_refresh")
    abuse_key = bool(os.getenv("ABUSEIPDB_API_KEY"))
    vt_key = bool(os.getenv("VIRUSTOTAL_API_KEY"))
    nvd_key = bool(os.getenv("NVD_API_KEY"))
    st.markdown(
        f"""
        <div class="soc-hero">
            <div class="soc-kicker">SOC / Threat Operations</div>
            <h1>Monitor the Situation Dashboard</h1>
            <div class="soc-subtitle">
                Threat intelligence, triage workflow, CVE enrichment, audit trail, and reporting in one analyst workspace.
            </div>
            <div class="soc-pill-row">
                {integration_pill("VirusTotal", "key loaded" if vt_key else "local mode", "ok" if vt_key else "warn")}
                {integration_pill("AbuseIPDB", "key loaded" if abuse_key else "local mode", "ok" if abuse_key else "warn")}
                {integration_pill("NVD", "public API ready" if not nvd_key else "key loaded", "info" if not nvd_key else "ok")}
                {integration_pill("SQLite", "active", "ok")}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_refresh_control():
    with st.sidebar:
        st.header("Feed Control")
        clicked = st.button("Refresh threat feeds", use_container_width=True)
        if clicked:
            fetch_feed_items.clear()
            st.session_state["manual_refresh_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        status_slot = st.empty()
    return clicked, status_slot


def render_refresh_summary(status_slot, new_alerts: int, checked: int) -> None:
    last_refresh = st.session_state.get("manual_refresh_at", "Auto refresh every 15 min")
    status_slot.markdown(
        f"""
        <div class="soc-card">
            <div class="soc-card-title">Threat feed refresh</div>
            <div class="soc-card-copy">
                Last refresh: {last_refresh}<br/>
                New threats added: {new_alerts}<br/>
                Items checked: {checked}
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_metrics(df: pd.DataFrame) -> None:
    critical_count = int((df["severity"].astype(str) == "Critical").sum())
    high_count = int((df["severity"].astype(str) == "High").sum())
    active_count = int(df["status"].astype(str).isin(["New", "Investigating"]).sum())
    average_risk = round(float(df["risk"].mean()), 1) if not df.empty else 0
    latest = df["published_dt"].max().strftime("%Y-%m-%d %H:%M") if not df.empty else "No data"

    col1, col2, col3, col4, col5 = st.columns(5)
    with col1:
        metric_card("Critical", critical_count, "Alerts classified as critical.")
    with col2:
        metric_card("High", high_count, "Alerts classified as high.")
    with col3:
        metric_card("Active Cases", active_count, "Alerts still new or under investigation.")
    with col4:
        metric_card("Average Risk", average_risk, "Simple severity-based risk score.")
    with col5:
        metric_card("Latest Update", latest)


def render_charts(df: pd.DataFrame) -> None:
    left, right = st.columns([1, 1])

    with left:
        severity_counts = (
            df["severity"]
            .astype(str)
            .value_counts()
            .reindex(SEVERITY_ORDER)
            .fillna(0)
            .reset_index()
        )
        severity_counts.columns = ["severity", "count"]
        fig = px.bar(
            severity_counts,
            x="severity",
            y="count",
            color="severity",
            color_discrete_map=SEVERITY_COLORS,
            title="Alerts by Severity",
        )
        fig.update_layout(showlegend=False, height=360, margin=dict(l=20, r=20, t=55, b=20))
        apply_plot_theme(fig)
        st.plotly_chart(fig, use_container_width=True)

    with right:
        source_counts = df["source"].value_counts().reset_index()
        source_counts.columns = ["source", "count"]
        fig = px.pie(
            source_counts,
            names="source",
            values="count",
            title="Alerts by Source",
            hole=0.45,
            color_discrete_sequence=["#35d07f", "#49d6ff", "#ffd166", "#ff9f43", "#ff4d5e", "#9aa8bd", "#8b5cf6"],
        )
        fig.update_layout(height=360, margin=dict(l=20, r=20, t=55, b=20))
        apply_plot_theme(fig)
        st.plotly_chart(fig, use_container_width=True)

    trend = df.groupby("date", as_index=False)["risk"].mean()
    fig = px.line(trend, x="date", y="risk", markers=True, title="Average Risk Trend")
    fig.update_traces(line=dict(color="#35d07f", width=3), marker=dict(color="#49d6ff", size=8))
    fig.update_layout(height=330, margin=dict(l=20, r=20, t=55, b=20))
    apply_plot_theme(fig)
    st.plotly_chart(fig, use_container_width=True)


def render_map(df: pd.DataFrame) -> None:
    geo_df = df.dropna(subset=["lat", "lon"]).copy()
    if geo_df.empty:
        return

    fig = px.scatter_geo(
        geo_df,
        lat="lat",
        lon="lon",
        size="risk",
        color="severity",
        hover_name="title",
        hover_data=["source", "category", "country"],
        projection="natural earth",
        title="Global Situation Map",
        color_discrete_map=SEVERITY_COLORS,
    )
    fig.update_layout(
        height=420,
        margin=dict(l=20, r=20, t=55, b=20),
        geo=dict(
            bgcolor="rgba(0,0,0,0)",
            landcolor="#151f2b",
            oceancolor="#080b10",
            lakecolor="#080b10",
            coastlinecolor="#38465a",
            showland=True,
            showocean=True,
            showlakes=True,
        ),
    )
    apply_plot_theme(fig)
    st.plotly_chart(fig, use_container_width=True)


def render_alert_table(df: pd.DataFrame) -> None:
    st.subheader("Live Alert Queue")
    visible = df[
        [
            "published",
            "status",
            "assigned_to",
            "severity",
            "risk",
            "source",
            "category",
            "title",
            "summary",
            "link",
        ]
    ].copy()
    st.dataframe(
        visible,
        use_container_width=True,
        hide_index=True,
        column_config={
            "link": st.column_config.LinkColumn("link"),
            "summary": st.column_config.TextColumn("summary", width="large"),
            "title": st.column_config.TextColumn("title", width="large"),
        },
    )


def render_investigation_panel(df: pd.DataFrame) -> None:
    st.subheader("Alert Investigation Workflow")

    if "alert_id" not in df.columns or df.empty:
        st.info("No saved alerts are available for investigation yet.")
        return

    status_counts = (
        df["status"]
        .astype(str)
        .value_counts()
        .reindex(STATUS_ORDER)
        .fillna(0)
        .astype(int)
    )
    status_cols = st.columns(len(STATUS_ORDER))
    for index, status in enumerate(STATUS_ORDER):
        status_cols[index].metric(status, int(status_counts.get(status, 0)))

    st.markdown("#### Update Case")
    alerts = df.drop_duplicates("alert_id").head(300)
    options = {
        f"{row['status']} | {row['severity']} | {row['source']} | {row['title'][:90]}": row["alert_id"]
        for _, row in alerts.iterrows()
    }

    with st.form("investigation_form"):
        selected_label = st.selectbox("Alert", list(options.keys()))
        new_status = st.selectbox("New Status", STATUS_ORDER, index=1)
        owner = st.text_input("Owner", value="SOC Analyst")
        disposition = st.selectbox(
            "Disposition",
            ["Unreviewed", "True Positive", "False Positive", "Benign", "Needs Monitoring"],
        )
        action_taken = st.text_area(
            "Action Taken",
            placeholder="Example: Checked source, confirmed affected system, opened patch task...",
        )
        submitted = st.form_submit_button("Save investigation update", use_container_width=True)

    if submitted:
        update_investigation(
            options[selected_label],
            new_status,
            owner,
            disposition,
            action_taken,
        )
        st.success("Investigation update saved in SQLite.")

    st.markdown("#### Active Queue")
    active = df[df["status"].astype(str).isin(["New", "Investigating"])].copy()
    if active.empty:
        st.info("No active investigations.")
    else:
        st.dataframe(
            active[
                [
                    "status",
                    "assigned_to",
                    "severity",
                    "risk",
                    "source",
                    "category",
                    "published",
                    "title",
                    "summary",
                ]
            ],
            use_container_width=True,
            hide_index=True,
            column_config={
                "title": st.column_config.TextColumn("title", width="large"),
                "summary": st.column_config.TextColumn("summary", width="large"),
            },
        )

    st.markdown("#### Investigation History")
    investigations = pd.DataFrame(load_investigations())
    if investigations.empty:
        st.info("No investigation updates saved yet.")
    else:
        st.dataframe(
            investigations[
                [
                    "created_at",
                    "status",
                    "owner",
                    "disposition",
                    "severity",
                    "source",
                    "title",
                    "action_taken",
                ]
            ],
            use_container_width=True,
            hide_index=True,
            column_config={
                "title": st.column_config.TextColumn("title", width="large"),
                "action_taken": st.column_config.TextColumn("action_taken", width="large"),
            },
        )


def render_database_history(df: pd.DataFrame) -> None:
    st.subheader("Database History")
    counts = load_table_counts()
    col1, col2, col3, col4, col5, col6, col7 = st.columns(7)
    col1.metric("Alerts", counts["alerts"])
    col2.metric("Sources", counts["sources"])
    col3.metric("Notes", counts["alert_notes"])
    col4.metric("Investigations", counts["investigations"])
    col5.metric("API Lookups", counts["api_lookups"])
    col6.metric("NVD CVEs", counts["nvd_cves"])
    col7.metric("Audit Logs", counts["audit_logs"])

    history_columns = [
        "published",
        "first_seen",
        "last_seen",
        "status",
        "assigned_to",
        "status_updated_at",
        "severity",
        "risk",
        "cvss_score",
        "api_risk_delta",
        "source_reliability",
        "source",
        "category",
        "title",
        "summary",
        "risk_factors",
        "link",
    ]
    visible_columns = [column for column in history_columns if column in df.columns]
    history = df[visible_columns].copy()
    csv_data = history.to_csv(index=False).encode("utf-8")

    st.download_button(
        "Download alerts CSV",
        data=csv_data,
        file_name="alerts_history.csv",
        mime="text/csv",
        use_container_width=True,
    )
    st.dataframe(
        history,
        use_container_width=True,
        hide_index=True,
        column_config={
            "link": st.column_config.LinkColumn("link"),
            "summary": st.column_config.TextColumn("summary", width="large"),
            "title": st.column_config.TextColumn("title", width="large"),
        },
    )


def render_notes_panel(df: pd.DataFrame) -> None:
    st.subheader("Alert Notes")

    if "alert_id" not in df.columns or df.empty:
        st.info("No saved alerts are available for notes yet.")
        return

    alerts = df.drop_duplicates("alert_id").head(200)
    options = {
        f"{row['severity']} | {row['source']} | {row['title'][:90]}": row["alert_id"]
        for _, row in alerts.iterrows()
    }

    with st.form("note_form"):
        selected_label = st.selectbox("Alert", list(options.keys()))
        note = st.text_area("Note", placeholder="Example: Patch priority, owner, investigation result...")
        submitted = st.form_submit_button("Save note", use_container_width=True)

    if submitted:
        add_note(options[selected_label], note)
        st.success("Note saved in SQLite.")

    notes = pd.DataFrame(load_notes())
    if notes.empty:
        st.info("No notes saved yet.")
        return

    st.dataframe(
        notes[["created_at", "severity", "source", "title", "note"]],
        use_container_width=True,
        hide_index=True,
        column_config={
            "title": st.column_config.TextColumn("title", width="large"),
            "note": st.column_config.TextColumn("note", width="large"),
        },
    )


def render_threat_lookup_panel(df: pd.DataFrame) -> None:
    st.subheader("Real Threat Intelligence Lookup")
    st.caption("Uses VirusTotal, AbuseIPDB, and NVD. Add API keys in .env for VirusTotal and AbuseIPDB.")

    with st.form("real_lookup_form"):
        provider = st.selectbox("Provider", ["VirusTotal", "AbuseIPDB", "NVD"])
        indicator_type = st.selectbox("Indicator Type", ["IP", "Domain", "URL", "Hash", "CVE"])
        indicator_value = st.text_input("Indicator Value", placeholder="8.8.8.8, example.com, URL, hash, CVE-2026-0001")
        submitted = st.form_submit_button("Run lookup", use_container_width=True)

    if submitted:
        if not indicator_value.strip():
            st.warning("Add an indicator value first.")
        else:
            with st.spinner("Running lookup..."):
                result = run_threat_lookup(provider, indicator_type, indicator_value)
            st.success(result.get("summary", "Lookup completed."))
            st.json(result)

    cves = sorted(
        {
            cve
            for _, row in df.iterrows()
            for cve in extract_cves(f"{row.get('title', '')} {row.get('summary', '')}")
        }
    )
    if cves:
        st.markdown("#### CVEs found in alerts")
        selected_cve = st.selectbox("CVE from alerts", cves)
        if st.button("Enrich selected CVE with NVD", use_container_width=True):
            with st.spinner("Querying NVD..."):
                result = run_nvd_lookup(selected_cve)
            st.success(result.get("summary", "NVD enrichment completed."))
            st.json(result)

    lookups = pd.DataFrame(load_api_lookups())
    st.markdown("#### Lookup History")
    if lookups.empty:
        st.info("No lookups recorded yet.")
    else:
        st.dataframe(lookups, use_container_width=True, hide_index=True)

    nvd_cves = pd.DataFrame(load_nvd_cves())
    st.markdown("#### NVD CVE Cache")
    if nvd_cves.empty:
        st.info("No NVD CVEs cached yet.")
    else:
        st.dataframe(
            nvd_cves,
            use_container_width=True,
            hide_index=True,
            column_config={
                "description": st.column_config.TextColumn("description", width="large"),
                "affected_products": st.column_config.TextColumn("affected_products", width="large"),
            },
        )


def render_reports_panel(df: pd.DataFrame) -> None:
    st.subheader("PDF Reports")
    st.write("Generate a SOC report with critical alerts, active investigations, resolved alerts, notes, and timestamp.")

    preview = {
        "critical_alerts": int((df["severity"].astype(str) == "Critical").sum()),
        "active_investigations": int(df["status"].astype(str).isin(["New", "Investigating"]).sum()),
        "resolved_alerts": int((df["status"].astype(str) == "Resolved").sum()),
        "notes": len(load_notes()),
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
    }
    st.json(preview)

    if st.button("Generate PDF report", use_container_width=True):
        st.session_state["soc_report_pdf"] = generate_report_pdf(df)
        st.session_state["soc_report_name"] = f"soc_report_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.pdf"
        log_audit("report_generated", "report", "soc_pdf", "format", "", "pdf")

    if "soc_report_pdf" in st.session_state:
        st.download_button(
            "Download SOC PDF report",
            data=st.session_state["soc_report_pdf"],
            file_name=st.session_state.get("soc_report_name", "soc_report.pdf"),
            mime="application/pdf",
            use_container_width=True,
        )


def render_admin_panel() -> None:
    st.subheader("Database Admin")

    counts = pd.DataFrame(
        [{"table": table, "rows": count} for table, count in load_table_counts().items()]
    )
    st.dataframe(counts, use_container_width=True, hide_index=True)

    st.markdown("#### Sources")
    st.dataframe(pd.DataFrame(load_sources()), use_container_width=True, hide_index=True)

    st.markdown("#### Users")
    st.dataframe(pd.DataFrame(load_users()), use_container_width=True, hide_index=True)

    st.markdown("#### Audit Logs")
    audit_logs = pd.DataFrame(load_audit_logs())
    if audit_logs.empty:
        st.info("No audit logs recorded yet.")
    else:
        st.dataframe(audit_logs, use_container_width=True, hide_index=True)


def render_api_status(checked_count: int, total_alerts: int) -> None:
    with st.sidebar:
        st.divider()
        st.header("Integrations")
        abuse_key = bool(os.getenv("ABUSEIPDB_API_KEY"))
        vt_key = bool(os.getenv("VIRUSTOTAL_API_KEY"))
        st.markdown(
            f"""
            <div class="soc-card">
                <div class="soc-card-title">Threat Lookup Status</div>
                <div class="soc-card-copy">
                    {integration_pill("VirusTotal", "key loaded" if vt_key else "local mode", "ok" if vt_key else "warn")}
                    {integration_pill("AbuseIPDB", "key loaded" if abuse_key else "local mode", "ok" if abuse_key else "warn")}
                    {integration_pill("NVD", "public ready", "info")}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        if not abuse_key or not vt_key:
            st.caption("Local mode means the API key is not in .env yet. The app still works; live reputation lookup starts after you add keys.")
        st.divider()
        st.header("Database")
        st.markdown(
            f"""
            <div class="soc-card">
                <div class="soc-card-title">SQLite active</div>
                <div class="soc-card-copy">
                    Saved alerts: {total_alerts}<br/>
                    Checked this refresh: {checked_count}<br/>
                    Store: {DB_PATH.name}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def main() -> None:
    render_header()
    _, refresh_status_slot = render_refresh_control()
    before_alert_count = count_alerts()
    feed_items = fetch_feed_items()
    checked_count = save_alerts([*feed_items, *SAMPLE_INCIDENTS])
    after_alert_count = count_alerts()
    new_alerts = max(0, after_alert_count - before_alert_count)
    st.session_state["last_new_alerts"] = new_alerts
    st.session_state["last_checked_alerts"] = checked_count
    render_refresh_summary(refresh_status_slot, new_alerts, checked_count)
    recalculate_all_alert_risks()
    df = build_dataframe(load_alerts())
    filtered = filter_dataframe(df)
    render_api_status(checked_count, len(df))

    board_tab, investigations_tab, lookup_tab, reports_tab, history_tab, notes_tab, admin_tab = st.tabs(
        ["Situation Board", "Investigations", "Threat Lookup", "Reports", "Database History", "Notes", "Admin"]
    )

    with board_tab:
        if filtered.empty:
            st.warning("No alerts match the selected filters.")
        else:
            render_metrics(filtered)
            render_charts(filtered)
            render_map(filtered)
            render_alert_table(filtered)

    with investigations_tab:
        render_investigation_panel(df)

    with lookup_tab:
        render_threat_lookup_panel(df)

    with reports_tab:
        render_reports_panel(df)

    with history_tab:
        render_database_history(filtered if not filtered.empty else df)

    with notes_tab:
        render_notes_panel(df)

    with admin_tab:
        render_admin_panel()


if __name__ == "__main__":
    main()
