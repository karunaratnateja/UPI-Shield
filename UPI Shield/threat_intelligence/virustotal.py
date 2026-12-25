"""VirusTotal API v3 URL lookup integration (failsafe, cached, timeout-protected)."""

from __future__ import annotations

import base64
import hashlib
import os
from typing import Any

import requests

from database.models import get_cached_threat_intel, set_cached_threat_intel, utc_now_iso

VT_URL_REPORT_BASE = "https://www.virustotal.com/api/v3/urls/"


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def check_virustotal(url: str, timeout: int = 6, cache_ttl: int = 900) -> dict[str, Any]:
    """Query VirusTotal API v3 URL report endpoint if VIRUSTOTAL_API_KEY is set."""
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    checked_at = utc_now_iso()

    if not api_key:
        return {
            "source": "VirusTotal",
            "status": "not_configured",
            "verdict_label": "API Configuration Missing",
            "threat_category": "",
            "flagged": False,
            "details": "API key not configured (VIRUSTOTAL_API_KEY).",
            "checked_at": checked_at,
            "cached": False,
        }

    url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
    cache_key = f"vt:{url_hash}"
    cached = get_cached_threat_intel(cache_key)
    if cached:
        return cached

    url_id = _vt_url_id(url)
    try:
        resp = requests.get(
            f"{VT_URL_REPORT_BASE}{url_id}",
            headers={"x-apikey": api_key},
            timeout=timeout,
        )
        if resp.status_code == 429:
            return {
                "source": "VirusTotal",
                "status": "rate_limited",
                "verdict_label": "Rate Limited",
                "threat_category": "",
                "flagged": False,
                "details": "Rate limit reached (HTTP 429).",
                "checked_at": checked_at,
                "cached": False,
            }
        if resp.status_code == 404:
            result = {
                "source": "VirusTotal",
                "status": "ok",
                "verdict_label": "No Known Threat Found",
                "threat_category": "",
                "flagged": False,
                "details": "URL not previously indexed in VirusTotal (does not guarantee safety).",
                "checked_at": checked_at,
                "cached": False,
            }
            set_cached_threat_intel(cache_key, "VirusTotal", result, ttl_seconds=cache_ttl)
            return result
        if resp.status_code != 200:
            return {
                "source": "VirusTotal",
                "status": "unavailable",
                "verdict_label": "Check Unavailable",
                "threat_category": "",
                "flagged": False,
                "details": f"Service returned HTTP {resp.status_code}.",
                "checked_at": checked_at,
                "cached": False,
            }

        data = resp.json()
        stats = (
            data.get("data", {})
            .get("attributes", {})
            .get("last_analysis_stats", {})
        )
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        flagged = malicious > 0 or suspicious >= 2
        result = {
            "source": "VirusTotal",
            "status": "ok",
            "verdict_label": "Known Threat Detected" if flagged else "No Known Threat Found",
            "threat_category": f"Malicious: {malicious}, Suspicious: {suspicious}" if flagged else "",
            "flagged": flagged,
            "details": f"Detections — Malicious: {malicious}, Suspicious: {suspicious}.",
            "checked_at": checked_at,
            "cached": False,
        }
        set_cached_threat_intel(cache_key, "VirusTotal", result, ttl_seconds=cache_ttl)
        return result

    except requests.Timeout:
        return {
            "source": "VirusTotal",
            "status": "unavailable",
            "verdict_label": "Check Unavailable",
            "threat_category": "",
            "flagged": False,
            "details": "Request timed out.",
            "checked_at": checked_at,
            "cached": False,
        }
    except requests.RequestException as exc:
        return {
            "source": "VirusTotal",
            "status": "unavailable",
            "verdict_label": "Check Unavailable",
            "threat_category": "",
            "flagged": False,
            "details": f"Network/API error: {type(exc).__name__}.",
            "checked_at": checked_at,
            "cached": False,
        }
