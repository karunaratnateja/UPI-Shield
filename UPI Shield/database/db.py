"""SQLite connection manager and schema initialization for UPI Shield."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "upi_shield.db"


def get_db_path() -> Path:
    """Resolve SQLite database path (respecting optional UPI_SHIELD_DB_PATH env var)."""
    env_override = os.getenv("UPI_SHIELD_DB_PATH", "").strip()
    if env_override:
        p = Path(env_override)
        return p if p.is_absolute() else (PROJECT_ROOT / p)
    return DEFAULT_DB_PATH


def get_connection() -> sqlite3.Connection:
    """Open a configured SQLite connection with foreign keys and Row factory."""
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def init_db() -> None:
    """Create database tables and indexes idempotently."""
    conn = get_connection()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                preferred_language TEXT NOT NULL DEFAULT 'en',
                preferred_theme TEXT NOT NULL DEFAULT 'Light',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                scan_type TEXT NOT NULL CHECK (scan_type IN ('UPI Link', 'QR Code')),
                scanned_data TEXT NOT NULL,
                extracted_domain TEXT DEFAULT '',
                risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
                risk_level TEXT NOT NULL CHECK (risk_level IN ('Low Risk', 'Medium Risk', 'High Risk')),
                detection_result TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                analysis_source TEXT NOT NULL DEFAULT 'Rule-Based Engine',
                scanned_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_scan_history_user_scanned
                ON scan_history(user_id, scanned_at DESC);

            CREATE INDEX IF NOT EXISTS idx_scan_history_user_type
                ON scan_history(user_id, scan_type);

            CREATE INDEX IF NOT EXISTS idx_scan_history_user_risk
                ON scan_history(user_id, risk_level);

            CREATE TABLE IF NOT EXISTS fraud_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                suspicious_upi_id TEXT,
                suspicious_url TEXT,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                incident_date TEXT,
                payment_status TEXT,
                evidence_filename TEXT,
                status TEXT NOT NULL DEFAULT 'Submitted'
                    CHECK (status IN ('Submitted', 'Under Review', 'Resolved')),
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_reports_user_created
                ON fraud_reports(user_id, created_at DESC);

            CREATE TABLE IF NOT EXISTS threat_intel_cache (
                cache_key TEXT PRIMARY KEY,
                source TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                checked_at TEXT NOT NULL,
                expires_at REAL NOT NULL
            );
            """
        )

        # Migrate any legacy `scans` rows into `scan_history` if upgrading an older DB file
        legacy = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='scans'"
        ).fetchone()
        if legacy:
            existing_count = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
            if existing_count == 0:
                conn.execute(
                    """
                    INSERT INTO scan_history (
                        id, user_id, scan_type, scanned_data, extracted_domain,
                        risk_score, risk_level, detection_result, details_json,
                        analysis_source, scanned_at
                    )
                    SELECT
                        id, user_id, scan_type, target_input, COALESCE(extracted_domain, ''),
                        risk_score, risk_category, explanation, details_json,
                        analysis_source, created_at
                    FROM scans
                    """
                )

        conn.commit()
    finally:
        conn.close()
