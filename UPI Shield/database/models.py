"""Repository helpers for users, scans, fraud reports, and threat intel cache.

All user-facing queries are strictly parameterized and scoped by `user_id`
so every user's scans, statistics, and reports remain private.
"""

from __future__ import annotations

import datetime as dt
import json
import sqlite3
import time
from typing import Any

import pandas as pd

from database.db import get_connection


def utc_now_iso() -> str:
    """Return current timestamp as clean readable UTC string."""
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------------------
# Users Repository
# ---------------------------------------------------------------------------
def create_user(full_name: str, email: str, password_hash: str) -> tuple[bool, int | None, str]:
    """Insert a new user record; returns (success, user_id, error_message)."""
    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO users (full_name, email, password_hash, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (full_name.strip(), email.strip().lower(), password_hash, utc_now_iso()),
        )
        conn.commit()
        return True, int(cur.lastrowid), ""
    except sqlite3.IntegrityError:
        return False, None, "An account with this email address already exists."
    except sqlite3.Error as exc:
        return False, None, f"Database error during signup: {exc}"
    finally:
        conn.close()


def get_user_by_email(email: str) -> dict[str, Any] | None:
    """Look up a user by case-insensitive email."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE lower(email) = lower(?)",
            ((email or "").strip(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_id(user_id: int) -> dict[str, Any] | None:
    """Look up a user by primary key."""
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT id, full_name, email, preferred_language, preferred_theme, created_at
            FROM users WHERE id = ?
            """,
            (int(user_id),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_with_hash_by_id(user_id: int) -> dict[str, Any] | None:
    """Fetch user row including password hash for password verification."""
    conn = get_connection()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def update_user_password(user_id: int, new_password_hash: str) -> bool:
    """Update a user's bcrypt password hash."""
    conn = get_connection()
    try:
        cur = conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (new_password_hash, int(user_id)),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def update_user_preferences(
    user_id: int,
    preferred_language: str | None = None,
    preferred_theme: str | None = None,
) -> bool:
    """Persist language and/or theme preferences for a user."""
    updates: list[str] = []
    params: list[Any] = []
    if preferred_language in {"en", "te", "hi"}:
        updates.append("preferred_language = ?")
        params.append(preferred_language)
    if preferred_theme in {"Light", "Dark"}:
        updates.append("preferred_theme = ?")
        params.append(preferred_theme)
    if not updates:
        return False

    params.append(int(user_id))
    conn = get_connection()
    try:
        cur = conn.execute(
            f"UPDATE users SET {', '.join(updates)} WHERE id = ?",
            tuple(params),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Scans Repository (Strictly scoped by user_id)
# ---------------------------------------------------------------------------
def save_scan(
    user_id: int,
    scan_type: str,
    target_input: str,
    extracted_domain: str,
    risk_score: int,
    risk_category: str,
    explanation: str,
    details: dict[str, Any],
    analysis_source: str = "Rule-Based Engine",
) -> int:
    """Persist a completed URL or QR scan record into scan_history and return its ID."""
    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO scan_history (
                user_id, scan_type, scanned_data, extracted_domain,
                risk_score, risk_level, detection_result, details_json,
                analysis_source, scanned_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(user_id),
                scan_type,
                target_input,
                extracted_domain,
                int(max(0, min(100, risk_score))),
                risk_category,
                explanation,
                json.dumps(details, ensure_ascii=False),
                analysis_source,
                utc_now_iso(),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def get_user_scans(user_id: int, limit: int | None = None) -> list[dict[str, Any]]:
    """Return scan records belonging strictly to the specified user."""
    rows, _ = query_user_scans(user_id=user_id, limit=limit)
    return rows


def query_user_scans(
    user_id: int,
    scan_type: str = "All",
    risk_level: str = "All",
    detection_filter: str = "All",
    date_from: str | None = None,
    date_to: str | None = None,
    search_query: str = "",
    sort_by: str = "Newest First",
    limit: int | None = None,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    """Query user's scan_history with parameterized SQL filters and pagination."""
    where_clauses = ["user_id = ?"]
    params: list[Any] = [int(user_id)]

    if scan_type in {"UPI Link", "QR Code"}:
        where_clauses.append("scan_type = ?")
        params.append(scan_type)

    if risk_level in {"Low Risk", "Medium Risk", "High Risk"}:
        where_clauses.append("risk_level = ?")
        params.append(risk_level)

    if detection_filter == "Threats / Indicators Found":
        where_clauses.append("risk_score > 0")
    elif detection_filter == "No Indicators Found":
        where_clauses.append("risk_score = 0")

    if date_from:
        where_clauses.append("substr(scanned_at, 1, 10) >= ?")
        params.append(str(date_from))

    if date_to:
        where_clauses.append("substr(scanned_at, 1, 10) <= ?")
        params.append(str(date_to))

    q = (search_query or "").strip().lower()
    if q:
        like_pat = f"%{q}%"
        # Support searching by formatted ID like SCN-0005 or numeric ID
        clean_num = q.replace("scn-", "").lstrip("0")
        if clean_num.isdigit():
            where_clauses.append(
                "(lower(scanned_data) LIKE ? OR lower(extracted_domain) LIKE ? "
                "OR lower(detection_result) LIKE ? OR id = ?)"
            )
            params.extend([like_pat, like_pat, like_pat, int(clean_num)])
        else:
            where_clauses.append(
                "(lower(scanned_data) LIKE ? OR lower(extracted_domain) LIKE ? "
                "OR lower(detection_result) LIKE ?)"
            )
            params.extend([like_pat, like_pat, like_pat])

    where_sql = " AND ".join(where_clauses)
    order_map = {
        "Newest First": "id DESC",
        "Oldest First": "id ASC",
        "Highest Risk": "risk_score DESC, id DESC",
        "Lowest Risk": "risk_score ASC, id DESC",
    }
    order_sql = order_map.get(sort_by, "id DESC")

    conn = get_connection()
    try:
        total_count = int(
            conn.execute(
                f"SELECT COUNT(*) FROM scan_history WHERE {where_sql}",
                tuple(params),
            ).fetchone()[0]
        )

        query = f"""
            SELECT id, user_id, scan_type,
                   scanned_data AS target_input,
                   extracted_domain,
                   risk_score,
                   risk_level AS risk_category,
                   detection_result AS explanation,
                   details_json,
                   analysis_source,
                   scanned_at AS created_at
            FROM scan_history
            WHERE {where_sql}
            ORDER BY {order_sql}
        """
        q_params = list(params)
        if limit is not None and limit > 0:
            query += " LIMIT ? OFFSET ?"
            q_params.extend([int(limit), max(0, int(offset))])

        rows = conn.execute(query, tuple(q_params)).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            try:
                item["details"] = json.loads(item["details_json"])
            except json.JSONDecodeError:
                item["details"] = {}
            results.append(item)
        return results, total_count
    except sqlite3.Error:
        return [], 0
    finally:
        conn.close()


def get_user_scan_by_id(user_id: int, scan_id: int) -> dict[str, Any] | None:
    """Fetch a single scan record ONLY if it belongs to `user_id`."""
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT id, user_id, scan_type,
                   scanned_data AS target_input,
                   extracted_domain,
                   risk_score,
                   risk_level AS risk_category,
                   detection_result AS explanation,
                   details_json,
                   analysis_source,
                   scanned_at AS created_at
            FROM scan_history
            WHERE id = ? AND user_id = ?
            """,
            (int(scan_id), int(user_id)),
        ).fetchone()
        if not row:
            return None
        item = dict(row)
        try:
            item["details"] = json.loads(item["details_json"])
        except json.JSONDecodeError:
            item["details"] = {}
        return item
    except sqlite3.Error:
        return None
    finally:
        conn.close()


def get_user_scans_df(user_id: int) -> pd.DataFrame:
    """Return user's scan history formatted as a pandas DataFrame."""
    scans = get_user_scans(user_id)
    if not scans:
        return pd.DataFrame(
            columns=[
                "id",
                "Scan ID",
                "Scan Type",
                "URL / UPI ID",
                "Result",
                "Risk Score",
                "Explanation",
                "Source",
                "Date",
            ]
        )
    rows = [
        {
            "id": s["id"],
            "Scan ID": f"SCN-{s['id']:04d}",
            "Scan Type": s["scan_type"],
            "URL / UPI ID": s["target_input"],
            "Result": s["risk_category"],
            "Risk Score": int(s["risk_score"]),
            "Explanation": s["explanation"],
            "Source": s["analysis_source"],
            "Date": s["created_at"],
        }
        for s in scans
    ]
    return pd.DataFrame(rows)


def delete_user_scan(user_id: int, scan_id: int) -> bool:
    """Delete a scan record ONLY if it belongs to the specified user."""
    conn = get_connection()
    try:
        cur = conn.execute(
            "DELETE FROM scan_history WHERE id = ? AND user_id = ?",
            (int(scan_id), int(user_id)),
        )
        conn.commit()
        return cur.rowcount > 0
    except sqlite3.Error:
        return False
    finally:
        conn.close()


def get_user_dashboard_stats(user_id: int) -> dict[str, int]:
    """Calculate real dashboard metrics from SQLite (returns zeros if no data)."""
    conn = get_connection()
    try:
        scan_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN risk_level = 'Low Risk' THEN 1 ELSE 0 END) AS low_risk_scans,
                SUM(CASE WHEN risk_level = 'Medium Risk' THEN 1 ELSE 0 END) AS medium_risk_scans,
                SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END) AS high_risk_scans,
                SUM(CASE WHEN scan_type = 'UPI Link' THEN 1 ELSE 0 END) AS link_scans,
                SUM(CASE WHEN scan_type = 'QR Code' THEN 1 ELSE 0 END) AS qr_scans
            FROM scan_history
            WHERE user_id = ?
            """,
            (int(user_id),),
        ).fetchone()

        report_row = conn.execute(
            "SELECT COUNT(*) AS total_reports FROM fraud_reports WHERE user_id = ?",
            (int(user_id),),
        ).fetchone()

        return {
            "total_scans": int(scan_row["total_scans"] or 0),
            "low_risk_scans": int(scan_row["low_risk_scans"] or 0),
            "medium_risk_scans": int(scan_row["medium_risk_scans"] or 0),
            "high_risk_scans": int(scan_row["high_risk_scans"] or 0),
            "link_scans": int(scan_row["link_scans"] or 0),
            "qr_scans": int(scan_row["qr_scans"] or 0),
            "total_reports": int(report_row["total_reports"] or 0),
        }
    except sqlite3.Error:
        return {
            "total_scans": 0,
            "low_risk_scans": 0,
            "medium_risk_scans": 0,
            "high_risk_scans": 0,
            "link_scans": 0,
            "qr_scans": 0,
            "total_reports": 0,
        }
    finally:
        conn.close()


def get_user_daily_trend_df(user_id: int, days: int = 7) -> pd.DataFrame:
    """Return real per-day counts for the past `days` days from SQLite."""
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT substr(scanned_at, 1, 10) AS day_str, risk_level, COUNT(*) AS cnt
            FROM scan_history
            WHERE user_id = ?
            GROUP BY day_str, risk_level
            """,
            (int(user_id),),
        ).fetchall()
    except sqlite3.Error:
        rows = []
    finally:
        conn.close()

    today = dt.datetime.now(dt.timezone.utc).date()
    day_keys = [(today - dt.timedelta(days=offset)) for offset in range(days - 1, -1, -1)]
    data_map: dict[str, dict[str, int]] = {
        d.isoformat(): {"Low Risk": 0, "Medium Risk": 0, "High Risk": 0} for d in day_keys
    }
    for row in rows:
        day_str = row["day_str"]
        cat = row["risk_level"]
        if day_str in data_map and cat in data_map[day_str]:
            data_map[day_str][cat] = int(row["cnt"])

    return pd.DataFrame(
        {
            "Day": [d.strftime("%b %d") for d in day_keys],
            "Low Risk": [data_map[d.isoformat()]["Low Risk"] for d in day_keys],
            "Medium Risk": [data_map[d.isoformat()]["Medium Risk"] for d in day_keys],
            "High Risk": [data_map[d.isoformat()]["High Risk"] for d in day_keys],
        }
    )


# ---------------------------------------------------------------------------
# Fraud Reports Repository (Strictly scoped by user_id)
# ---------------------------------------------------------------------------
def create_fraud_report(
    user_id: int,
    suspicious_upi_id: str,
    suspicious_url: str,
    category: str,
    description: str,
    incident_date: str,
    payment_status: str,
    evidence_filename: str = "",
) -> int:
    """Store a user-submitted suspicious item report (never auto-marked confirmed fraud)."""
    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO fraud_reports (
                user_id, suspicious_upi_id, suspicious_url, category,
                description, incident_date, payment_status, evidence_filename,
                status, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'Submitted', ?)
            """,
            (
                int(user_id),
                (suspicious_upi_id or "").strip(),
                (suspicious_url or "").strip(),
                category,
                description.strip(),
                incident_date,
                payment_status,
                evidence_filename,
                utc_now_iso(),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def get_user_fraud_reports(user_id: int) -> list[dict[str, Any]]:
    """Return all fraud reports submitted by the given user."""
    conn = get_connection()
    try:
        rows = conn.execute(
            """
            SELECT id, user_id, suspicious_upi_id, suspicious_url, category,
                   description, incident_date, payment_status, evidence_filename,
                   status, created_at
            FROM fraud_reports
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (int(user_id),),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def delete_user_fraud_report(user_id: int, report_id: int) -> bool:
    """Delete a fraud report ONLY if it belongs to the specified user."""
    conn = get_connection()
    try:
        cur = conn.execute(
            "DELETE FROM fraud_reports WHERE id = ? AND user_id = ?",
            (int(report_id), int(user_id)),
        )
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Threat Intelligence Cache Repository
# ---------------------------------------------------------------------------
def get_cached_threat_intel(cache_key: str) -> dict[str, Any] | None:
    """Retrieve a non-expired cached threat intelligence response."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT payload_json, checked_at, expires_at FROM threat_intel_cache WHERE cache_key = ?",
            (cache_key,),
        ).fetchone()
        if not row:
            return None
        if float(row["expires_at"]) < time.time():
            return None
        data = json.loads(row["payload_json"])
        data["cached"] = True
        data["checked_at"] = row["checked_at"]
        return data
    except (sqlite3.Error, json.JSONDecodeError, ValueError):
        return None
    finally:
        conn.close()


def set_cached_threat_intel(
    cache_key: str,
    source: str,
    payload: dict[str, Any],
    ttl_seconds: int = 900,
) -> None:
    """Store a threat intelligence lookup in SQLite cache."""
    conn = get_connection()
    try:
        checked_at = payload.get("checked_at") or utc_now_iso()
        expires_at = time.time() + max(60, int(ttl_seconds))
        conn.execute(
            """
            INSERT INTO threat_intel_cache (cache_key, source, payload_json, checked_at, expires_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                source = excluded.source,
                payload_json = excluded.payload_json,
                checked_at = excluded.checked_at,
                expires_at = excluded.expires_at
            """,
            (cache_key, source, json.dumps(payload, ensure_ascii=False), checked_at, expires_at),
        )
        conn.commit()
    except sqlite3.Error:
        pass
    finally:
        conn.close()
