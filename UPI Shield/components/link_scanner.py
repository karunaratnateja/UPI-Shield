"""Real UPI Link & URL Fraud Scanner component for UPI Shield."""

from __future__ import annotations

import plotly.graph_objects as go
import streamlit as st

from components.common import (
    esc,
    get_theme_tokens,
    render_page_header,
    render_threat_intel_cards,
    score_color,
    status_badge_html,
)
from database.models import save_scan
from detection.explainability import build_explanation
from detection.risk_engine import compute_risk_assessment
from detection.url_analyzer import analyze_url
from ml.predict import predict_url_fraud
from threat_intelligence import check_all_threat_intel
from utils.translations import get_lang, t, translate_risk_category


def _clear_link_scanner() -> None:
    st.session_state["link_url_input"] = ""
    st.session_state["link_scan_result"] = None


def _load_sample_link() -> None:
    """Load a clearly labelled synthetic test example (not a real-world fraud URL)."""
    st.session_state["link_url_input"] = (
        "upi://pay?pa=merchant-test@okicici&pn=Sample%20Store&am=199.00&cu=INR&tn=Order101&tr=TXN12345"
    )
    st.session_state["link_scan_result"] = None


def _build_risk_gauge(score: int) -> go.Figure:
    tokens = get_theme_tokens()
    bar_color = score_color(score)

    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": " / 100", "font": {"size": 24, "color": tokens["plotly_font"]}},
            title={"text": "Risk Score", "font": {"size": 13, "color": tokens["text_muted"]}},
            gauge={
                "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": tokens["text_muted"]},
                "bar": {"color": bar_color, "thickness": 0.30},
                "bgcolor": tokens["surface_alt"],
                "borderwidth": 1,
                "bordercolor": tokens["border"],
                "steps": [
                    {"range": [0, 29], "color": "rgba(22, 163, 74, 0.20)"},
                    {"range": [29, 69], "color": "rgba(245, 158, 11, 0.22)"},
                    {"range": [69, 100], "color": "rgba(220, 38, 38, 0.22)"},
                ],
                "threshold": {
                    "line": {"color": bar_color, "width": 3},
                    "thickness": 0.78,
                    "value": score,
                },
            },
        )
    )
    fig.update_layout(
        height=230,
        margin=dict(l=18, r=18, t=34, b=10),
        paper_bgcolor=tokens["plotly_bg"],
        font=dict(family="Inter, sans-serif", color=tokens["plotly_font"]),
    )
    return fig


def _render_threat_intel_section(ti: dict) -> None:
    if not ti or not ti.get("queried"):
        reason = (ti or {}).get("reason", "Threat intelligence lookup was not applicable.")
        st.caption(reason)
        return

    services = ti.get("services") or {}
    cols = st.columns(len(services) if services else 1)
    for col, (name, res) in zip(cols, services.items()):
        status = res.get("status", "unavailable")
        flagged = bool(res.get("flagged", False))
        checked_at = res.get("checked_at", "N/A")
        cached_txt = " (Cached)" if res.get("cached") else ""
        if status == "ok":
            badge = (
                '<span class="us-badge us-badge-danger">Flagged</span>'
                if flagged
                else '<span class="us-badge us-badge-safe">No Match</span>'
            )
        elif status == "not_configured":
            badge = '<span class="us-badge us-badge-neutral">API Key Missing</span>'
        elif status == "rate_limited":
            badge = '<span class="us-badge us-badge-warning">Rate Limited</span>'
        else:
            badge = '<span class="us-badge us-badge-warning">Unavailable</span>'

        with col:
            st.markdown(
                '<div class="us-detail-item" style="height:100%;">'
                f'<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;">'
                f'<strong style="font-size:0.86rem;">{esc(name)}</strong>{badge}'
                '</div>'
                f'<div style="font-size:0.82rem;color:var(--us-text-secondary);line-height:1.45;">{esc(res.get("details", ""))}</div>'
                f'<div style="font-size:0.74rem;color:var(--us-text-muted);margin-top:6px;">Checked: {esc(checked_at)}{esc(cached_txt)}</div>'
                '</div>',
                unsafe_allow_html=True,
            )


def render_link_scanner(user: dict) -> None:
    """Render the real UPI Link / URL fraud analysis page."""
    render_page_header(
        t("link_title"),
        t("link_subtitle"),
        badge_text="Live Security Analysis",
    )

    if st.session_state.get("pref_show_tips", True):
        st.markdown(
            '<div class="us-card">'
            '<div class="us-card-title">🛡️ Safe Static Link Inspection</div>'
            '<p class="us-card-subtitle" style="margin-bottom:0;">'
            'Submitted URLs are parsed safely without ever opening or fetching them (SSRF-safe). '
            'Enter an <code>http://</code>, <code>https://</code>, or <code>upi://pay?...</code> link below.'
            '</p>'
            '</div>',
            unsafe_allow_html=True,
        )

    with st.container(border=True):
        st.markdown(
            f'<div class="us-card-title">🔗 {esc(t("lbl_enter_url"))}</div>'
            '<div class="us-card-subtitle">Paste any payment link, shortened URL, or UPI URI to inspect it.</div>',
            unsafe_allow_html=True,
        )

        url_value = st.text_input(
            "Payment URL or UPI Link",
            key="link_url_input",
            placeholder="https://example-merchant.com/pay or upi://pay?pa=merchant@okaxis&pn=Store",
            label_visibility="collapsed",
        )

        b1, b2, b3 = st.columns([1.4, 1.0, 0.9])
        with b1:
            scan_clicked = st.button(
                f"🛡️ {t('btn_scan_link')}",
                key="link_scan_btn",
                type="primary",
                width="stretch",
            )
        with b2:
            st.button(
                f"🧪 {t('btn_sample_link')}",
                key="link_sample_btn",
                type="secondary",
                width="stretch",
                help="Load a clearly labelled test example link",
                on_click=_load_sample_link,
            )
        with b3:
            st.button(
                f"🧹 {t('btn_clear')}",
                key="link_clear_btn",
                type="secondary",
                width="stretch",
                on_click=_clear_link_scanner,
            )

    if scan_clicked:
        with st.spinner("Analyzing URL structure, phishing patterns, threat intelligence & ML status..."):
            url_res = analyze_url(url_value)
            if not url_res.get("valid"):
                st.error(url_res.get("error", "Invalid URL input."))
            else:
                normalized = url_res["normalized_url"]
                ti_res = check_all_threat_intel(normalized)
                ml_res = (
                    predict_url_fraud(normalized)
                    if normalized.lower().startswith(("http://", "https://"))
                    else {"available": False, "status": "ML URL model applies to HTTP/HTTPS URLs."}
                )

                assessment = compute_risk_assessment(
                    findings=url_res.get("findings", []),
                    threat_intel=ti_res,
                    ml_prediction=ml_res,
                )
                explanation_obj = build_explanation(
                    assessment,
                    scan_type="UPI Link",
                    lang=get_lang(),
                    passed_checks=url_res.get("positive_observations", []),
                )

                try:
                    scan_id = save_scan(
                        user_id=int(user["id"]),
                        scan_type="UPI Link",
                        target_input=url_res["original_url"],
                        extracted_domain=url_res["domain"],
                        risk_score=assessment["risk_score"],
                        risk_category=assessment["risk_category"],
                        explanation=explanation_obj["summary"],
                        details={
                            "normalized_url": normalized,
                            "domain": url_res["domain"],
                            "subdomain": url_res.get("subdomain", ""),
                            "url_length": url_res.get("url_length", len(normalized)),
                            "is_upi_uri": url_res.get("is_upi_uri", False),
                            "upi_params": url_res.get("upi_params", {}),
                            "positive_observations": url_res.get("positive_observations", []),
                            "findings": assessment["findings"],
                            "threat_intel": ti_res,
                            "ml_prediction": ml_res,
                            "recommendations": explanation_obj["recommendations"],
                        },
                        analysis_source=assessment["analysis_source"],
                    )
                    db_saved = True
                except Exception:
                    scan_id = 0
                    db_saved = False
                    st.warning("Scan completed, but could not be saved to SQLite history right now.")

                st.session_state["link_scan_result"] = {
                    "scan_id": scan_id,
                    "db_saved": db_saved,
                    "original_url": url_res["original_url"],
                    "normalized_url": normalized,
                    "domain": url_res["domain"],
                    "subdomain": url_res.get("subdomain", ""),
                    "url_length": url_res.get("url_length", len(normalized)),
                    "is_upi_uri": url_res.get("is_upi_uri", False),
                    "upi_params": url_res.get("upi_params", {}),
                    "positive_observations": url_res.get("positive_observations", []),
                    "assessment": assessment,
                    "explanation": explanation_obj,
                    "threat_intel": ti_res,
                    "ml_prediction": ml_res,
                }

                cat = assessment["risk_category"]
                if cat == "High Risk":
                    st.error(f"🚨 {t('alert_high_risk')}")
                elif cat == "Medium Risk":
                    st.warning(f"⚠️ {t('alert_medium_risk')}")
                else:
                    st.info(f"ℹ️ {t('alert_no_threats')}")

    result = st.session_state.get("link_scan_result")
    if result:
        assessment = result["assessment"]
        expl = result["explanation"]
        score = int(assessment["risk_score"])
        category = assessment["risk_category"]
        accent = score_color(score)

        st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)
        with st.container(border=True):
            st.markdown(
                '<div class="us-result-header">'
                '<div>'
                f'<div class="us-card-title">📋 Scan Result · <span class="us-mono">SCN-{result["scan_id"]:04d}</span></div>'
                f'<div class="us-card-subtitle" style="margin-bottom:0;">Engine: {esc(assessment["analysis_source"])}</div>'
                '</div>'
                f'<div>{status_badge_html(category)}</div>'
                '</div>',
                unsafe_allow_html=True,
            )

            left_col, right_col = st.columns([1.45, 1])
            with left_col:
                st.markdown(
                    '<div class="us-detail-grid">'
                    '<div class="us-detail-item">'
                    '<div class="us-detail-label">Original URL</div>'
                    f'<div class="us-detail-val us-mono">{esc(result["original_url"])}</div>'
                    '</div>'
                    '<div class="us-detail-item">'
                    '<div class="us-detail-label">Extracted Domain / Target</div>'
                    f'<div class="us-detail-val us-mono">{esc(result["domain"])}</div>'
                    '</div>'
                    '<div class="us-detail-item">'
                    '<div class="us-detail-label">Risk Category</div>'
                    f'<div class="us-detail-val" style="color:{accent};">{esc(translate_risk_category(category))}</div>'
                    '</div>'
                    '<div class="us-detail-item">'
                    '<div class="us-detail-label">Risk Score</div>'
                    f'<div class="us-detail-val" style="color:{accent};">{score} / 100</div>'
                    '</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )

                st.markdown(
                    '<div class="us-detail-item" style="margin-bottom:12px;">'
                    '<div class="us-detail-label">Detection Summary</div>'
                    f'<div style="font-size:0.89rem;color:var(--us-text-secondary);line-height:1.55;">{esc(expl["summary"])}</div>'
                    f'<div style="font-size:0.78rem;color:var(--us-text-muted);margin-top:6px;">{esc(expl["disclaimer"])}</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )

            with right_col:
                st.plotly_chart(_build_risk_gauge(score), width="stretch", config={"displayModeBar": False})
                st.progress(score / 100.0, text=f"Risk Meter: {score}/100 ({category})")

            # 3-Way Engine Status Strip
            e1, e2, e3 = st.columns(3)
            with e1:
                st.markdown(
                    '<div class="us-detail-item">'
                    '<div class="us-detail-label">Rule-Based Analysis</div>'
                    f'<div class="us-detail-val" style="font-size:0.84rem;">{esc(assessment.get("rule_based_status", "Performed"))}</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )
            with e2:
                st.markdown(
                    '<div class="us-detail-item">'
                    '<div class="us-detail-label">ML Classification</div>'
                    f'<div class="us-detail-val" style="font-size:0.84rem;">{esc(assessment.get("ml_status", "Unavailable"))}</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )
            with e3:
                st.markdown(
                    '<div class="us-detail-item">'
                    '<div class="us-detail-label">Threat Intelligence Status</div>'
                    f'<div class="us-detail-val" style="font-size:0.84rem;">{esc(assessment.get("threat_intel_status", "Unavailable"))}</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )

            if result.get("is_upi_uri"):
                up = result.get("upi_params") or {}
                st.markdown(
                    '<div class="us-detail-grid">'
                    f'<div class="us-detail-item"><div class="us-detail-label">Payee Address (pa)</div><div class="us-detail-val us-mono">{esc(up.get("pa") or "—")}</div></div>'
                    f'<div class="us-detail-item"><div class="us-detail-label">Payee Name (pn)</div><div class="us-detail-val">{esc(up.get("pn") or "—")}</div></div>'
                    f'<div class="us-detail-item"><div class="us-detail-label">Amount (am) &amp; Currency (cu)</div><div class="us-detail-val">{esc(up.get("am") or "Not specified")} {esc(up.get("cu") or "INR")}</div></div>'
                    f'<div class="us-detail-item"><div class="us-detail-label">Note (tn) &amp; Ref (tr)</div><div class="us-detail-val">{esc(up.get("tn") or "—")} · {esc(up.get("tr") or "—")}</div></div>'
                    '</div>',
                    unsafe_allow_html=True,
                )

            findings = assessment.get("findings", [])
            positives = result.get("positive_observations", [])
            ind_col, pos_col, rec_col = st.columns(3)
            with ind_col:
                if findings:
                    items_html = "".join(
                        f"<li><strong>{esc(f['title'])}</strong> (+{int(f['weight'])}) — {esc(f['detail'])}</li>"
                        for f in findings
                    )
                else:
                    items_html = "<li>No suspicious structural or heuristic warning signs triggered.</li>"
                st.markdown(
                    '<div class="us-detail-item" style="height:100%;">'
                    '<div class="us-detail-label">Detected Warning Signs</div>'
                    f'<ul class="us-list">{items_html}</ul>'
                    '</div>',
                    unsafe_allow_html=True,
                )
            with pos_col:
                pos_html = (
                    "".join(f"<li>✅ {esc(p)}</li>" for p in positives)
                    if positives
                    else "<li>No positive structural signals recorded.</li>"
                )
                st.markdown(
                    '<div class="us-detail-item" style="height:100%;border-left:3px solid #16A34A;">'
                    '<div class="us-detail-label">Positive Security Observations</div>'
                    f'<ul class="us-list">{pos_html}</ul>'
                    '</div>',
                    unsafe_allow_html=True,
                )
            with rec_col:
                recs_html = "".join(f"<li>{esc(r)}</li>" for r in expl["recommendations"])
                st.markdown(
                    '<div class="us-detail-item" style="height:100%;border-left:3px solid #14B8A6;">'
                    '<div class="us-detail-label">Security Recommendations</div>'
                    f'<ul class="us-list">{recs_html}</ul>'
                    '</div>',
                    unsafe_allow_html=True,
                )

            unavailable_checks = expl.get("unavailable_checks") or []
            if unavailable_checks:
                unav_html = "".join(f"<li>{esc(u)}</li>" for u in unavailable_checks)
                st.markdown(
                    '<div class="us-detail-item" style="margin-top:10px;border-left:3px solid #64748B;">'
                    '<div class="us-detail-label">Unavailable / Unperformed Checks</div>'
                    f'<ul class="us-list">{unav_html}</ul>'
                    '</div>',
                    unsafe_allow_html=True,
                )

            st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)
            st.markdown("#### 🌐 Live Threat Intelligence Status")
            render_threat_intel_cards(result.get("threat_intel"))
