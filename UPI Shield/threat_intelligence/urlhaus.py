"""URLhaus API v1 integration (failsafe, cached, timeout-protected)."""

from __future__ import annotations

import hashlib
import os
from typing import Any

import requests

from database.models import get_cached_threat_intel, set_cached_threat_intel, utc_now_iso

URLHAUS_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"


def check_urlhaus(url: str, timeout: int = 6, cache_ttl: int = 900) -> dict[str, Any]:
    """Query URLhaus API if URLHAUS_AUTH_KEY is configured."""
    auth_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()
    checked_at = utc_now_iso()

    if not auth_key:
        return {
            "source": "URLhaus",
            "status": "not_configured",
            "verdict_label": "API Configuration Missing",
            "threat_category": "",
            "flagged": False,
            "details": "Auth key not configured (URLHAUS_AUTH_KEY).",
            "checked_at": checked_at,
            "cached": False,
        }

    url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
    cache_key = f"urlhaus:{url_hash}"
    cached = get_cached_threat_intel(cache_key)
    if cached:
        return cached

    try:
        resp = requests.post(
            URLHAUS_ENDPOINT,
            headers={"Auth-Key": auth_key},
            data={"url": url},
            timeout=timeout,
        )
        if resp.status_code == 429:
            return {
                "source": "URLhaus",
                "status": "rate_limited",
                "verdict_label": "Rate Limited",
                "threat_category": "",
                "flagged": False,
                "details": "Rate limit reached (HTTP 429).",
                "checked_at": checked_at,
                "cached": False,
            }
        if resp.status_code != 200:
            return {
                "source": "URLhaus",
                "status": "unavailable",
                "verdict_label": "Check Unavailable",
                "threat_category": "",
                "flagged": False,
                "details": f"Service returned HTTP {resp.status_code}.",
                "checked_at": checked_at,
                "cached": False,
            }

        data = resp.json()
        q_status = data.get("query_status", "")
        if q_status == "ok":
            threat = data.get("threat", "malware_download")
            url_status = data.get("url_status", "unknown")
            result = {
                "source": "URLhaus",
                "status": "ok",
                "verdict_label": "Known Threat Detected",
                "threat_category": str(threat),
                "flagged": True,
                "details": f"Listed in URLhaus (threat: {threat}, status: {url_status}).",
                "checked_at": checked_at,
                "cached": False,
            }
        else:
            result = {
                "source": "URLhaus",
                "status": "ok",
                "verdict_label": "No Known Threat Found",
                "threat_category": "",
                "flagged": False,
                "details": "URL not listed in URLhaus (does not guarantee safety).",
                "checked_at": checked_at,
                "cached": False,
            }

        set_cached_threat_intel(cache_key, "URLhaus", result, ttl_seconds=cache_ttl)
        return result

    except requests.Timeout:
        return {
            "source": "URLhaus",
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
            "source": "URLhaus",
            "status": "unavailable",
            "verdict_label": "Check Unavailable",
            "threat_category": "",
            "flagged": False,
            "details": f"Network/API error: {type(exc).__name__}.",
            "checked_at": checked_at,
            "cached": False,
        }
