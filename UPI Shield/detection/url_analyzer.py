"""Safe static URL & UPI link analyzer for UPI Shield.

Never opens, fetches, or follows redirects for submitted URLs (SSRF-safe).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

from detection.upi_parser import parse_upi_uri
from utils.validators import normalize_and_validate_url

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy",
    "cutt.ly", "shorturl.at", "rebrand.ly", "tiny.cc", "buff.ly", "soo.gd",
    "bl.ink", "s.id", "shorte.st", "adf.ly", "clk.sh", "v.gd",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq", "work", "zip",
    "mov", "loan", "buzz", "icu", "vip", "club", "info", "win", "bid",
    "stream", "download", "racing", "party", "date", "faith",
}

SUSPICIOUS_KEYWORDS = {
    "cashback", "reward", "prize", "lottery", "winner", "jackpot", "kyc",
    "verify", "urgent", "claim", "bonus", "refund", "blocked", "suspend",
    "suspended", "reactivate", "helpline", "support", "free-money", "gift",
    "scratch", "collect", "pan-update", "aadhaar", "electricity-bill",
}

REDIRECT_PARAM_KEYS = {
    "redirect", "redirect_url", "redirect_uri", "url", "next", "target",
    "dest", "destination", "return", "returnurl", "continue", "redir", "goto",
}

OFFICIAL_BRAND_DOMAINS: dict[str, set[str]] = {
    "paytm": {"paytm.com", "paytm.in"},
    "phonepe": {"phonepe.com"},
    "googlepay": {"pay.google.com"},
    "gpay": {"pay.google.com"},
    "bhim": {"bhimupi.org.in", "npci.org.in"},
    "npci": {"npci.org.in"},
    "sbi": {"onlinesbi.sbi", "sbi.co.in", "bank.sbi"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "axis": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "amazon": {"amazon.in", "amazon.com"},
    "flipkart": {"flipkart.com"},
}

LOOKALIKE_BRAND_TOKENS = [
    ("paytm", ["paytm", "paytmm", "paytm-"]),
    ("phonepe", ["phonepe", "phonepay", "phonpe"]),
    ("gpay", ["gpay", "googlepay", "g-pay"]),
    ("bhim", ["bhim", "bhimupi"]),
    ("sbi", ["onlinesbi", "sbi-kyc", "sbicard", "sbiyono"]),
    ("hdfc", ["hdfc", "hdfcbank"]),
    ("icici", ["icici", "icicibank"]),
    ("axis", ["axisbank"]),
    ("npci", ["npci"]),
]


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (ca != cb)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def _is_ip_host(hostname: str) -> bool:
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _detect_brand_lookalike(hostname: str) -> str | None:
    host = hostname.lower()
    # Check if host is an exact official domain or legitimate subdomain
    for brand, official_set in OFFICIAL_BRAND_DOMAINS.items():
        for official in official_set:
            if host == official or host.endswith("." + official):
                return None

    labels = [lbl for lbl in host.split(".") if lbl]
    sld = labels[-2] if len(labels) >= 2 else host

    for brand, variants in LOOKALIKE_BRAND_TOKENS:
        for v in variants:
            if v in host:
                return brand
        if len(brand) >= 4 and abs(len(sld) - len(brand)) <= 2:
            if _levenshtein(sld, brand) == 1:
                return brand
    return None


def analyze_url(raw_url: str) -> dict[str, Any]:
    """Perform safe, static structural and heuristic analysis on a URL or UPI URI."""
    is_valid, normalized, err = normalize_and_validate_url(raw_url)
    if not is_valid:
        return {
            "valid": False,
            "error": err,
            "original_url": raw_url,
            "normalized_url": "",
            "domain": "",
            "scheme": "",
            "findings": [],
        }

    parsed = urlparse(normalized)
    scheme = (parsed.scheme or "").lower()
    findings: list[dict[str, Any]] = []

    def add_finding(rule_id: str, title: str, detail: str, weight: int, severity: str) -> None:
        findings.append(
            {
                "rule_id": rule_id,
                "title": title,
                "detail": detail,
                "weight": weight,
                "severity": severity,
            }
        )

    # Handle upi:// links pasted directly into Link Scanner
    if scheme == "upi":
        upi_parsed = parse_upi_uri(normalized)
        action = upi_parsed["action"]
        upi_params = upi_parsed["params"]
        pa = upi_params["pa"]
        pn = upi_params["pn"]
        tn = upi_params["tn"]
        am = upi_params["am"]
        cu = upi_params["cu"]
        tr = upi_params["tr"]
        embedded_url = upi_params["url"]
        positive_observations: list[str] = []

        if action == "pay":
            positive_observations.append("Uses standard `upi://pay` URI scheme.")
        elif action == "collect":
            add_finding(
                "upi_collect_action",
                "UPI Collect Request URI",
                "Link uses `upi://collect`. Approving collect requests debits your account.",
                24,
                "medium",
            )

        if not pa:
            add_finding(
                "upi_missing_pa",
                "Missing Payee Address (pa)",
                "This UPI link does not specify a payee VPA (`pa`), which is unusual and potentially malformed.",
                30,
                "high",
            )
        else:
            if not upi_parsed["vpa_valid"]:
                add_finding("upi_invalid_pa", "Malformed UPI ID", upi_parsed["vpa_message"], 30, "high")
            else:
                positive_observations.append(f"Payee address `{pa}` matches valid UPI VPA syntax (syntax alone does not guarantee trust).")
            pa_lower = pa.lower()
            matched_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in pa_lower]
            if matched_kw:
                add_finding(
                    "upi_suspicious_pa_kw",
                    "Suspicious Keywords in Payee UPI ID",
                    f"Payee address `{pa}` contains scam-associated terms: {', '.join(matched_kw[:4])}.",
                    35,
                    "high",
                )

        combined_text = f"{pn} {tn}".lower()
        deceptive_terms = [kw for kw in SUSPICIOUS_KEYWORDS if kw in combined_text]
        if deceptive_terms:
            add_finding(
                "upi_deceptive_note",
                "Deceptive Payee Name or Note",
                f"Payee name/note includes lure terms ({', '.join(deceptive_terms[:4])}). Remember: UPI payments only SEND money.",
                28,
                "high",
            )

        if am:
            try:
                amt_val = float(am)
                if amt_val <= 0:
                    add_finding("upi_invalid_amount", "Invalid Payment Amount", f"Amount `{am}` is non-positive.", 15, "medium")
            except ValueError:
                add_finding("upi_non_numeric_amount", "Malformed Amount Parameter", f"Amount `{am}` is not a valid number.", 20, "medium")

        if cu and cu.upper() != "INR":
            add_finding("upi_unusual_currency", "Unexpected Currency Code", f"Currency `{cu}` is not INR.", 16, "medium")

        if embedded_url:
            add_finding(
                "upi_embedded_url",
                "Embedded External URL in UPI URI",
                f"UPI link embeds external URL `{embedded_url}`, which may redirect users to phishing pages.",
                20,
                "medium",
            )
        else:
            positive_observations.append("No external redirect URL embedded inside the UPI URI.")

        return {
            "valid": True,
            "error": "",
            "original_url": raw_url.strip(),
            "normalized_url": normalized,
            "domain": pa or "upi://pay",
            "subdomain": "",
            "url_length": len(raw_url.strip()),
            "scheme": scheme,
            "is_upi_uri": True,
            "upi_params": {"pa": pa, "pn": pn, "am": am, "cu": cu or "INR", "tn": tn, "tr": tr},
            "positive_observations": positive_observations,
            "findings": findings,
        }

    # Standard HTTP / HTTPS URL analysis
    hostname = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path or ''} {parsed.query or ''}".lower()
    full_lower = normalized.lower()
    host_parts = [p for p in hostname.split(".") if p]
    subdomain = ".".join(host_parts[:-2]) if len(host_parts) > 2 else ""
    positive_observations = []

    # 1. HTTPS check (alone does NOT mark a link as fraudulent)
    if scheme != "https":
        add_finding(
            "url_no_https",
            "Unencrypted HTTP Link (No HTTPS)",
            "This link uses HTTP instead of HTTPS. Missing HTTPS alone does not prove fraud, but legitimate payment portals enforce HTTPS.",
            15,
            "medium",
        )
    else:
        positive_observations.append("Uses HTTPS encryption for transport security.")

    # 2. IP address-based URL
    is_ip = _is_ip_host(hostname)
    if is_ip:
        add_finding(
            "url_ip_host",
            "Raw IP Address Used Instead of Domain",
            f"Host `{hostname}` is an IP address rather than a verified domain name — a common phishing tactic.",
            35,
            "high",
        )
    else:
        positive_observations.append("Uses a standard domain name rather than a raw IP address.")

    # 3. Embedded credentials (@ in netloc)
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        add_finding(
            "url_embedded_creds",
            "Embedded Credentials / '@' Obfuscation",
            "The URL contains `@` or embedded credentials in the host section, which can disguise the true destination domain.",
            35,
            "high",
        )

    # 4. URL shortener detection
    if hostname in URL_SHORTENERS:
        add_finding(
            "url_shortener",
            "URL Shortener Detected",
            f"`{hostname}` hides the final destination URL. Scammers frequently use shorteners to mask phishing domains.",
            32,
            "medium",
        )
    else:
        positive_observations.append("Not a known URL shortening service.")

    # 5. Unusual domain extension (TLD)
    tld = hostname.rsplit(".", 1)[-1] if "." in hostname and not is_ip else ""
    if tld in SUSPICIOUS_TLDS:
        add_finding(
            "url_suspicious_tld",
            "Unusual or High-Risk Domain Extension",
            f"The top-level domain `.{tld}` is frequently abused in disposable scam and phishing campaigns.",
            22,
            "medium",
        )

    # 6. Punycode / IDN homograph check
    if "xn--" in hostname:
        add_finding(
            "url_punycode",
            "Internationalized (Punycode) Domain",
            f"Domain `{hostname}` uses Punycode (`xn--`), which can be used for lookalike homograph attacks.",
            25,
            "medium",
        )

    # 7. Lookalike / brand impersonation
    lookalike_brand = _detect_brand_lookalike(hostname)
    if lookalike_brand:
        add_finding(
            "url_brand_lookalike",
            f"Possible '{lookalike_brand.upper()}' Brand Impersonation",
            f"Domain `{hostname}` resembles or references `{lookalike_brand}` without matching its official domain.",
            38,
            "high",
        )

    # 8. Suspicious phishing/scam keywords
    matched_kws = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in full_lower})
    if matched_kws:
        weight = min(32, 14 + 6 * len(matched_kws))
        add_finding(
            "url_suspicious_keywords",
            "Suspicious Phishing / Lure Keywords",
            f"Detected scam-related terms in URL: {', '.join(matched_kws[:5])}.",
            weight,
            "high" if len(matched_kws) >= 2 else "medium",
        )

    # 9. Suspicious redirect parameters
    query_dict = parse_qs(parsed.query, keep_blank_values=True)
    found_redirects = [k for k in query_dict if k.lower() in REDIRECT_PARAM_KEYS]
    if found_redirects or re.search(r"https?://", parsed.query or "", re.IGNORECASE):
        add_finding(
            "url_suspicious_redirect",
            "Suspicious Redirect Parameter Detected",
            f"Query parameters ({', '.join(found_redirects) or 'embedded URL'}) may bounce users to another site.",
            22,
            "medium",
        )

    # 10. Excessive percent-encoding / unusual characters
    encoded_hits = len(re.findall(r"%[0-9a-fA-F]{2}", normalized))
    if encoded_hits >= 5:
        add_finding(
            "url_heavy_encoding",
            "Heavy URL Percent-Encoding",
            f"Detected {encoded_hits} percent-encoded sequences, which can obscure suspicious parameters.",
            14,
            "medium",
        )

    # 11. Excessive subdomains or hyphens
    dot_count = hostname.count(".")
    hyphen_count = hostname.count("-")
    if not is_ip and dot_count >= 4:
        add_finding(
            "url_deep_subdomains",
            "Excessive Subdomain Nesting",
            f"Hostname `{hostname}` has {dot_count + 1} levels, often used to hide the true root domain.",
            15,
            "medium",
        )
    if hyphen_count >= 3:
        add_finding(
            "url_many_hyphens",
            "Multiple Hyphens in Domain",
            f"Domain `{hostname}` contains {hyphen_count} hyphens, a common trait of auto-generated phishing URLs.",
            12,
            "low",
        )

    # 12. Unusual port or very long URL
    if parsed.port and parsed.port not in (80, 443):
        add_finding(
            "url_unusual_port",
            f"Non-Standard Network Port (:{parsed.port})",
            "Legitimate payment links rarely use non-standard ports.",
            18,
            "medium",
        )
    if len(normalized) > 120:
        add_finding(
            "url_long_length",
            "Unusually Long URL",
            f"URL length is {len(normalized)} characters; long URLs can obscure malicious parameters.",
            8,
            "low",
        )

    return {
        "valid": True,
        "error": "",
        "original_url": raw_url.strip(),
        "normalized_url": normalized,
        "domain": hostname,
        "subdomain": "" if is_ip else subdomain,
        "url_length": len(normalized),
        "scheme": scheme,
        "is_upi_uri": False,
        "path_and_query": path_and_query.strip(),
        "positive_observations": positive_observations,
        "findings": findings,
    }
