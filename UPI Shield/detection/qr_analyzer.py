"""QR code fraud analysis module reusing qr_decoder, upi_parser, and url_analyzer."""

from __future__ import annotations

from typing import Any

from PIL import Image

from detection.qr_decoder import decode_qr_codes_from_pil
from detection.upi_parser import parse_upi_uri
from detection.url_analyzer import SUSPICIOUS_KEYWORDS, analyze_url

KNOWN_UPI_HANDLES = {
    "okicici", "okhdfcbank", "oksbi", "okaxis", "ybl", "ibl", "axl",
    "paytm", "ptyes", "ptaxis", "pthdfc", "ptsbi", "upi", "apl", "rapl",
    "barodampay", "icici", "sbi", "hdfcbank", "axisbank", "kotak", "indus",
    "federal", "fbl", "idbi", "pnb", "boi", "cnrb", "unionbank", "jupiteraxis",
    "slice", "cred", "freecharge", "airtel", "airtelpaymentsbank", "jio",
    "postbank", "wahdfcbank", "wasbi", "waicici", "waaxis", "ikwik",
}

IMPERSONATED_PAYEE_TERMS = {
    "rbi", "npci", "reserve bank", "cashback", "refund", "customer care",
    "helpline", "support", "kyc", "prize", "lottery", "winner", "govt",
    "government", "income tax", "electricity",
}


def _analyze_single_payload(raw_qr_text: str) -> dict[str, Any]:
    """Analyze a single decoded QR payload by delegating to upi_parser & url_analyzer."""
    findings: list[dict[str, Any]] = []
    positive_observations: list[str] = []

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

    lowered = raw_qr_text.lower().strip()

    # Case 1: UPI Payment URI
    if lowered.startswith("upi://"):
        upi_parsed = parse_upi_uri(raw_qr_text)
        action = upi_parsed["action"]
        upi_params = upi_parsed["params"]
        pa = upi_params["pa"]
        pn = upi_params["pn"]
        am = upi_params["am"]
        cu = upi_params["cu"]
        tn = upi_params["tn"]
        embedded_url = upi_params["url"]

        if action == "pay":
            positive_observations.append("Decoded a standard `upi://pay` payment URI.")
        elif action == "collect":
            add_finding(
                "qr_upi_collect_action",
                "UPI Collect Request URI",
                "This QR uses `upi://collect`. Be cautious — approving collect requests debits your account.",
                25,
                "medium",
            )
        else:
            add_finding(
                "qr_upi_unusual_action",
                "Unusual UPI URI Action",
                f"QR specifies `upi://{action}` instead of standard `upi://pay`.",
                22,
                "medium",
            )

        if not pa:
            add_finding(
                "qr_missing_pa",
                "Missing Payee UPI Address (pa)",
                "The UPI QR code is missing the mandatory `pa` (payee address) parameter.",
                35,
                "high",
            )
        else:
            if not upi_parsed["vpa_valid"]:
                add_finding("qr_invalid_pa", "Malformed Payee UPI ID", upi_parsed["vpa_message"], 32, "high")
            else:
                positive_observations.append(
                    f"Payee address `{pa}` has valid VPA syntax (syntax does not verify the account holder's identity)."
                )
                local_part, handle = pa.lower().split("@", 1)
                if handle not in KNOWN_UPI_HANDLES:
                    add_finding(
                        "qr_uncommon_handle",
                        "Uncommon UPI Bank Handle",
                        f"Handle `@{handle}` is not in the common PSP handle list; verify the recipient carefully.",
                        12,
                        "low",
                    )
                pa_kws = [kw for kw in SUSPICIOUS_KEYWORDS if kw in local_part]
                if pa_kws:
                    add_finding(
                        "qr_suspicious_pa_kw",
                        "Suspicious Keywords in Payee UPI ID",
                        f"UPI ID `{pa}` contains scam-associated terms: {', '.join(pa_kws[:4])}.",
                        38,
                        "high",
                    )

        pn_lower = pn.lower()
        tn_lower = tn.lower()
        imp_hits = [t for t in IMPERSONATED_PAYEE_TERMS if t in pn_lower]
        if imp_hits:
            add_finding(
                "qr_deceptive_payee_name",
                "Potentially Deceptive Payee Name",
                f"Payee name `{pn}` references sensitive terms ({', '.join(imp_hits[:3])}). Verify legitimacy before paying.",
                32,
                "high",
            )

        tn_kws = [kw for kw in SUSPICIOUS_KEYWORDS if kw in tn_lower]
        if tn_kws or ("receive" in tn_lower and "cashback" in tn_lower) or "pin" in tn_lower:
            add_finding(
                "qr_deceptive_note",
                "Suspicious Transaction Note (tn)",
                f"Note `{tn}` uses reward/refund/PIN language. Remember: scanning a QR code ONLY sends money.",
                30,
                "high",
            )

        if am:
            try:
                amt = float(am)
                if amt <= 0:
                    add_finding("qr_non_positive_amount", "Invalid Pre-filled Amount", f"Amount `{am}` is zero or negative.", 16, "medium")
                elif amt >= 25000:
                    add_finding(
                        "qr_high_amount",
                        "High Pre-filled Payment Amount",
                        f"QR code pre-fills ₹{amt:,.2f}. Confirm the amount matches your intended purchase.",
                        14,
                        "medium",
                    )
            except ValueError:
                add_finding("qr_malformed_amount", "Malformed Amount Value", f"Amount `{am}` is not a valid number.", 20, "medium")

        if cu and cu.upper() != "INR":
            add_finding("qr_unexpected_currency", "Unexpected Currency Code", f"Currency `{cu}` is not INR.", 16, "medium")

        embedded_analysis = None
        if embedded_url:
            embedded_analysis = analyze_url(embedded_url)
            add_finding(
                "qr_embedded_url",
                "UPI QR Contains Embedded External URL",
                f"Embedded URL `{embedded_url}` was inspected alongside the UPI parameters.",
                18,
                "medium",
            )
            if embedded_analysis.get("valid"):
                findings.extend(embedded_analysis.get("findings", []))
        else:
            positive_observations.append("No external redirect URL embedded in this UPI QR.")

        return {
            "raw_data": raw_qr_text,
            "payload_type": "UPI Payment URI",
            "is_upi_uri": True,
            "upi_params": upi_params,
            "url_analysis": embedded_analysis,
            "positive_observations": positive_observations,
            "findings": findings,
        }

    # Case 2: HTTP/HTTPS or www URL inside QR code -> delegate to url_analyzer
    if lowered.startswith(("http://", "https://", "www.")):
        url_analysis = analyze_url(raw_qr_text)
        add_finding(
            "qr_non_upi_url",
            "QR Code Contains Web URL (Not a Standard UPI Payment URI)",
            "Instead of a `upi://pay` URI, this QR points to a website. Verify the destination before opening it.",
            24,
            "medium",
        )
        if url_analysis.get("valid"):
            findings.extend(url_analysis.get("findings", []))
            positive_observations.extend(url_analysis.get("positive_observations", []))
        return {
            "raw_data": raw_qr_text,
            "payload_type": "Web URL",
            "is_upi_uri": False,
            "upi_params": {},
            "url_analysis": url_analysis,
            "positive_observations": positive_observations,
            "findings": findings,
        }

    # Case 3: Unsupported / plain-text QR content
    add_finding(
        "qr_non_upi_text",
        "Unsupported / Non-UPI QR Content",
        "The decoded QR text is neither a `upi://pay` URI nor a web URL. Do not treat this as a UPI payment QR.",
        20,
        "medium",
    )
    return {
        "raw_data": raw_qr_text,
        "payload_type": "Unsupported / Plain Text",
        "is_upi_uri": False,
        "upi_params": {},
        "url_analysis": None,
        "positive_observations": [],
        "findings": findings,
    }


def analyze_qr_image(pil_image: Image.Image) -> dict[str, Any]:
    """Decode all QR codes in an image and run integrated fraud analysis."""
    decoded_ok, payloads, err = decode_qr_codes_from_pil(pil_image)
    if not decoded_ok or not payloads:
        return {
            "decoded": False,
            "error": err,
            "qr_count": 0,
            "raw_data": "",
            "all_raw_data": [],
            "is_upi_uri": False,
            "upi_params": {},
            "url_analysis": None,
            "positive_observations": [],
            "findings": [],
            "items": [],
        }

    analyzed_items = [_analyze_single_payload(p) for p in payloads]
    primary = analyzed_items[0]

    combined_findings: list[dict[str, Any]] = []
    combined_positives: list[str] = []
    for item in analyzed_items:
        combined_findings.extend(item["findings"])
        for pos in item["positive_observations"]:
            if pos not in combined_positives:
                combined_positives.append(pos)

    if len(analyzed_items) > 1:
        combined_findings.append(
            {
                "rule_id": "qr_multiple_codes",
                "title": f"Multiple QR Codes Detected ({len(analyzed_items)})",
                "detail": "Image contains multiple QR codes; verify which code you intended to scan to avoid sticker-swap confusion.",
                "weight": 15,
                "severity": "medium",
            }
        )

    return {
        "decoded": True,
        "error": "",
        "qr_count": len(analyzed_items),
        "raw_data": primary["raw_data"],
        "all_raw_data": payloads,
        "payload_type": primary["payload_type"],
        "is_upi_uri": primary["is_upi_uri"],
        "upi_params": primary["upi_params"],
        "url_analysis": primary["url_analysis"],
        "positive_observations": combined_positives,
        "findings": combined_findings,
        "items": analyzed_items,
    }
