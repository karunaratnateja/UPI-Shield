"""Google Safe Browsing API v4 integration (failsafe, cached, timeout-protected)."""

from __future__ import annotations

import hashlib
import os
from typing import Any

import requests

from database.models import get_cached_threat_intel, set_cached_threat_intel, utc_now_iso

GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def check_google_safe_browsing(url: str, timeout: int = 6, cache_ttl: int = 900) -> dict[str, Any]:
    """Query Google Safe Browsing API v4 if GOOGLE_SAFE_BROWSING_API_KEY is configured."""
    api_key = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    checked_at = utc_now_iso()

    if not api_key:
        return {
            "source": "Google Safe Browsing",
            "status": "not_configured",
            "verdict_label": "API Configuration Missing",
            "threat_category": "",
            "flagged": False,
            "details": "API key not configured (GOOGLE_SAFE_BROWSING_API_KEY).",
            "checked_at": checked_at,
            "cached": False,
        }

    url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
    cache_key = f"gsb:{url_hash}"
    cached = get_cached_threat_intel(cache_key)
    if cached:
        return cached

    payload = {
        "client": {"clientId": "upi-shield", "clientVersion": "1.0.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        resp = requests.post(
            GSB_ENDPOINT,
            params={"key": api_key},
            json=payload,
            timeout=timeout,
        )
        if resp.status_code == 429:
            return {
                "source": "Google Safe Browsing",
                "status": "rate_limited",
                "verdict_label": "Rate Limited",
                "threat_category": "",
                "flagged": False,
                "details": "Rate limit reached (HTTP 429). Try again later.",
                "checked_at": checked_at,
                "cached": False,
            }
        if resp.status_code != 200:
            return {
                "source": "Google Safe Browsing",
                "status": "unavailable",
                "verdict_label": "Check Unavailable",
                "threat_category": "",
                "flagged": False,
                "details": f"Service returned HTTP {resp.status_code}.",
                "checked_at": checked_at,
                "cached": False,
            }

        data = resp.json()
        matches = data.get("matches", [])
        if matches:
            threat_types = sorted({m.get("threatType", "THREAT") for m in matches})
            result = {
                "source": "Google Safe Browsing",
                "status": "ok",
                "verdict_label": "Known Threat Detected",
                "threat_category": ", ".join(threat_types),
                "flagged": True,
                "details": f"Flagged for: {', '.join(threat_types)}.",
                "checked_at": checked_at,
                "cached": False,
            }
        else:
            result = {
                "source": "Google Safe Browsing",
                "status": "ok",
                "verdict_label": "No Known Threat Found",
                "threat_category": "",
                "flagged": False,
                "details": "No threat matches reported (does not guarantee safety).",
                "checked_at": checked_at,
                "cached": False,
            }

        set_cached_threat_intel(cache_key, "Google Safe Browsing", result, ttl_seconds=cache_ttl)
        return result

    except requests.Timeout:
        return {
            "source": "Google Safe Browsing",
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
            "source": "Google Safe Browsing",
            "status": "unavailable",
            "verdict_label": "Check Unavailable",
            "threat_category": "",
            "flagged": False,
            "details": f"Network/API error: {type(exc).__name__}.",
            "checked_at": checked_at,
            "cached": False,
        }
