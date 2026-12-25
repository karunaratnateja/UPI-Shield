"""Explainable Fraud Detection & contextual safety recommendation generator."""

from __future__ import annotations

from typing import Any

from utils.translations import get_recommendations_for_category


def build_explanation(
    assessment: dict[str, Any],
    scan_type: str = "UPI Link",
    lang: str = "en",
    passed_checks: list[str] | None = None,
) -> dict[str, Any]:
    """Generate clear plain-language explanations, check breakdowns, and next steps."""
    score = int(assessment.get("risk_score", 0))
    category = assessment.get("risk_category", "Low Risk")
    findings = assessment.get("findings", [])
    unavailable = assessment.get("unavailable_checks", [])
    passed = list(passed_checks or [])

    if not findings:
        summary = (
            f"No known threat indicator was found in the available checks for this {scan_type} "
            f"(Risk Score: {score}/100 — {category}). This does not guarantee safety; always verify the recipient in your UPI app."
        )
    else:
        top_titles = [f["title"] for f in findings[:3]]
        summary = (
            f"{scan_type} received a Risk Score of {score}/100 ({category}) because {len(findings)} "
            f"indicator(s) were detected: {'; '.join(top_titles)}."
        )

    indicator_impacts = [
        {
            "title": str(f.get("title", "Indicator")),
            "detail": str(f.get("detail", "")),
            "impact": f"+{int(f.get('weight', 0))} pts",
            "severity": str(f.get("severity", "medium")),
        }
        for f in findings
    ]

    recommendations = list(get_recommendations_for_category(category, lang))
    rule_ids = {f.get("rule_id") for f in findings}
    if "url_shortener" in rule_ids:
        recommendations.append("Expand or verify the destination of shortened URLs before opening them.")
    if "qr_upi_collect_action" in rule_ids or "upi_collect_action" in rule_ids:
        recommendations.append("Decline unexpected UPI collect requests — approving a collect request debits your account.")

    return {
        "summary": summary,
        "indicator_impacts": indicator_impacts,
        "passed_checks": passed,
        "unavailable_checks": unavailable,
        "recommendations": recommendations,
        "disclaimer": assessment.get("verdict_disclaimer", ""),
    }
