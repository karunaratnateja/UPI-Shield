"""Lexical and structural feature extraction for URL fraud classification.

Consistent feature extraction used identically during both training and prediction.
Never feeds raw UPI personal details (payee names, transaction notes) into the ML model.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Any
from urllib.parse import parse_qs, urlparse

from detection.upi_parser import parse_upi_uri
from detection.url_analyzer import (
    REDIRECT_PARAM_KEYS,
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    URL_SHORTENERS,
    _detect_brand_lookalike,
)

FEATURE_NAMES: list[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "dot_count",
    "subdomain_count",
    "hyphen_count",
    "digit_count",
    "digit_ratio",
    "special_char_count",
    "encoded_char_count",
    "is_https",
    "is_ip_host",
    "is_shortener",
    "has_embedded_creds",
    "suspicious_tld",
    "has_punycode",
    "brand_lookalike",
    "suspicious_keyword_count",
    "has_redirect_param",
    "url_entropy",
]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_url_features(raw_url: str) -> list[float]:
    """Extract deterministic numeric features from an HTTP/HTTPS URL string."""
    candidate = (raw_url or "").strip()
    if "://" not in candidate:
        candidate = "http://" + candidate

    parsed = urlparse(candidate)
    hostname = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    full_lower = candidate.lower()

    is_ip = 0.0
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        is_ip = 1.0
    except ValueError:
        pass

    host_parts = [p for p in hostname.split(".") if p]
    subdomain_count = float(max(0, len(host_parts) - 2)) if not is_ip else 0.0
    tld = host_parts[-1] if len(host_parts) >= 2 and not is_ip else ""

    digits = sum(ch.isdigit() for ch in candidate)
    specials = sum(ch in "@?=&%_-~+" for ch in candidate)
    encoded_chars = len(re.findall(r"%[0-9a-fA-F]{2}", candidate))
    kw_hits = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in full_lower)
    query_keys = {k.lower() for k in parse_qs(query, keep_blank_values=True)}
    has_redir = 1.0 if (query_keys & REDIRECT_PARAM_KEYS or re.search(r"https?://", query, re.I)) else 0.0

    return [
        float(len(candidate)),
        float(len(hostname)),
        float(len(path)),
        float(hostname.count(".")),
        subdomain_count,
        float(hostname.count("-")),
        float(digits),
        float(digits / max(1, len(candidate))),
        float(specials),
        float(encoded_chars),
        1.0 if (parsed.scheme or "").lower() == "https" else 0.0,
        is_ip,
        1.0 if hostname in URL_SHORTENERS else 0.0,
        1.0 if (parsed.username or parsed.password or "@" in (parsed.netloc or "")) else 0.0,
        1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        1.0 if "xn--" in hostname else 0.0,
        1.0 if _detect_brand_lookalike(hostname) is not None else 0.0,
        float(kw_hits),
        has_redir,
        round(_shannon_entropy(candidate), 4),
    ]


def extract_upi_structural_summary(raw_upi_uri: str) -> dict[str, Any]:
    """Extract non-personal structural indicators from a UPI URI separately from URL ML."""
    parsed = parse_upi_uri(raw_upi_uri)
    p = parsed["params"]
    return {
        "action": parsed["action"],
        "has_pa": bool(p.get("pa")),
        "vpa_valid": bool(parsed["vpa_valid"]),
        "has_amount": bool(p.get("am")),
        "has_embedded_url": bool(p.get("url")),
        "embedded_url": p.get("url", ""),
    }
