"""Threat Intelligence orchestrator for UPI Shield."""

from __future__ import annotations

import os
from typing import Any

from dotenv import load_dotenv

from threat_intelligence.google_safe_browsing import check_google_safe_browsing
from threat_intelligence.urlhaus import check_urlhaus
from threat_intelligence.virustotal import check_virustotal


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)).strip())
    except (ValueError, AttributeError):
        return default


def check_all_threat_intel(url: str) -> dict[str, Any]:
    """Query configured threat intelligence providers for an HTTP/HTTPS URL.

    Never sends UPI payment URIs (`upi://...`) or personal data externally.
    """
    load_dotenv(override=False)
    timeout = max(2, min(15, _int_env("THREAT_INTEL_TIMEOUT_SECONDS", 6)))
    cache_ttl = max(60, _int_env("THREAT_INTEL_CACHE_TTL_SECONDS", 900))

    cleaned = (url or "").strip()
    if not cleaned.lower().startswith(("http://", "https://")):
        return {
            "queried": False,
            "reason": "Threat intelligence lookups apply only to HTTP/HTTPS web URLs.",
            "services": {},
        }

    services = {
        "Google Safe Browsing": check_google_safe_browsing(cleaned, timeout=timeout, cache_ttl=cache_ttl),
        "URLhaus": check_urlhaus(cleaned, timeout=timeout, cache_ttl=cache_ttl),
        "VirusTotal": check_virustotal(cleaned, timeout=timeout, cache_ttl=cache_ttl),
    }

    return {
        "queried": True,
        "services": services,
    }
