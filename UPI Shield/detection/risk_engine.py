"""Centralized Risk Score Engine (0-100) for UPI Shield.

Risk Categories:
- 0–29:  Low Risk
- 30–69: Medium Risk
- 70–100: High Risk

Precedence & Combination Rules:
1. Rule-based indicators are deduplicated by `rule_id` to prevent double-counting.
2. Verified Threat Intelligence hits (when configured & available) add +35..+55 and
   enforce a minimum score floor of 75 (High Risk) so an uncertain ML score cannot
   override a confirmed external threat match.
3. ML classification contributes up to +35 * fraud_probability ONLY when a trained
   model is available. Missing ML or unavailable APIs never count as proof of fraud.
"""

from __future__ import annotations

from typing import Any

LOW_MAX = 29
MEDIUM_MAX = 69


def categorize_risk(score: int) -> str:
    """Map a 0-100 score into Low Risk, Medium Risk, or High Risk."""
    if score <= LOW_MAX:
        return "Low Risk"
    if score <= MEDIUM_MAX:
        return "Medium Risk"
    return "High Risk"


def compute_risk_assessment(
    findings: list[dict[str, Any]],
    threat_intel: dict[str, Any] | None = None,
    ml_prediction: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Combine rule-based, ML, and threat-intelligence signals into a 0-100 score."""
    deduped: dict[str, dict[str, Any]] = {}
    for item in findings or []:
        rid = str(item.get("rule_id") or item.get("title") or "").strip()
        if rid and rid not in deduped:
            deduped[rid] = item

    unique_findings = list(deduped.values())
    rule_score = sum(max(0, int(f.get("weight", 0))) for f in unique_findings)

    unavailable_checks: list[str] = []

    # Threat Intelligence evaluation
    ti_score = 0
    ti_hits: list[str] = []
    ti_ok_providers: list[str] = []
    if threat_intel and threat_intel.get("queried"):
        services = threat_intel.get("services") or {}
        for svc_name, svc_res in services.items():
            status = svc_res.get("status", "unavailable")
            if status == "ok":
                ti_ok_providers.append(svc_name)
                if svc_res.get("flagged"):
                    ti_hits.append(svc_name)
            elif status == "not_configured":
                unavailable_checks.append(f"{svc_name} (API key not configured)")
            elif status == "rate_limited":
                unavailable_checks.append(f"{svc_name} (rate limited)")
            else:
                unavailable_checks.append(f"{svc_name} (service unavailable)")

        if ti_hits:
            ti_score = min(55, 35 + 10 * (len(ti_hits) - 1))
            unique_findings.append(
                {
                    "rule_id": "threat_intel_hit",
                    "title": f"Flagged by Threat Intelligence ({', '.join(ti_hits)})",
                    "detail": "External threat intelligence reported this URL as malicious or phishing.",
                    "weight": ti_score,
                    "severity": "high",
                }
            )
    else:
        unavailable_checks.append("External Threat Intelligence (only applies to HTTP/HTTPS web URLs)")

    # ML Classifier evaluation (only when trained model is actually loaded)
    ml_score = 0
    ml_used = False
    ml_status_text = "Unavailable (ML training pending)"
    if ml_prediction and ml_prediction.get("available"):
        ml_used = True
        fraud_prob = float(ml_prediction.get("fraud_probability", 0.0))
        ml_score = int(round(max(0.0, min(1.0, fraud_prob)) * 35))
        ml_status_text = f"Performed (Random Forest: {fraud_prob * 100:.1f}% risk likelihood)"
        if fraud_prob >= 0.65:
            unique_findings.append(
                {
                    "rule_id": "ml_high_prob",
                    "title": "ML Model High-Risk Pattern Match",
                    "detail": f"Trained Random Forest classifier estimated {fraud_prob * 100:.1f}% phishing/fraud likelihood.",
                    "weight": ml_score,
                    "severity": "high",
                }
            )
    else:
        reason = (ml_prediction or {}).get("status", "ML training pending")
        unavailable_checks.append(f"ML Fraud Classifier ({reason})")

    raw_total = rule_score + ti_score + ml_score
    # Precedence rule: confirmed external threat intel hit enforces High Risk floor (75)
    if ti_hits and raw_total < 75:
        raw_total = 75

    final_score = max(0, min(100, int(raw_total)))
    category = categorize_risk(final_score)

    sources = ["Rule-Based Security Engine"]
    if ti_ok_providers:
        sources.append(f"Threat Intel ({', '.join(ti_ok_providers)})")
    if ml_used:
        sources.append("Random Forest ML")

    ti_status_text = (
        f"Performed ({len(ti_ok_providers)}/3 providers active)"
        if ti_ok_providers
        else "Unavailable / Not Configured"
    )

    return {
        "risk_score": final_score,
        "risk_category": category,
        "findings": unique_findings,
        "rule_score": rule_score,
        "threat_intel_score": ti_score,
        "ml_score": ml_score,
        "ml_used": ml_used,
        "rule_based_status": f"Performed ({len(deduped)} indicator(s) triggered)",
        "ml_status": ml_status_text,
        "threat_intel_status": ti_status_text,
        "unavailable_checks": unavailable_checks,
        "analysis_source": " + ".join(sources),
        "verdict_disclaimer": (
            "This score is a security risk assessment based on available checks, NOT a guarantee or confirmed legal verdict. "
            "No known threat indicator in available checks does not guarantee safety."
        ),
    }
