"""Real QR Code Decoding & UPI Fraud Scanner component for UPI Shield."""

from __future__ import annotations

import plotly.graph_objects as go
import streamlit as st

from components.common import (
    COLORS,
    esc,
    get_theme_tokens,
    render_page_header,
    render_threat_intel_cards,
    score_color,
    status_badge_html,
)
from database.models import save_scan
from detection.explainability import build_explanation
from detection.qr_analyzer import analyze_qr_image
from detection.risk_engine import compute_risk_assessment
from threat_intelligence import check_all_threat_intel
from utils.translations import get_lang, t, translate_risk_category
from utils.validators import validate_uploaded_image


def _reset_qr_uploader() -> None:
    st.session_state["qr_uploader_version"] = st.session_state.get("qr_uploader_version", 0) + 1
    st.session_state["qr_scan_result"] = None
    st.session_state["qr_last_file_sig"] = None


def _build_qr_risk_breakdown_chart(assessment: dict) -> go.Figure:
    """Build a Plotly bar chart of actual risk contribution by engine category."""
    tokens = get_theme_tokens()
    categories = ["Rule-Based", "Threat Intel", "ML Classifier", "Final Score"]
    values = [
        min(100, int(assessment.get("rule_score", 0))),
        min(100, int(assessment.get("threat_intel_score", 0))),
        min(100, int(assessment.get("ml_score", 0))),
        int(assessment.get("risk_score", 0)),
    ]
    bar_colors = [
        COLORS["secondary"],
        COLORS["warning"],
        COLORS["accent"],
        score_color(int(assessment.get("risk_score", 0))),
    ]
    fig = go.Figure(
        data=[
            go.Bar(
                x=categories,
                y=values,
                marker_color=bar_colors,
                text=[str(v) for v in values],
                textposition="auto",
                textfont=dict(color="#FFFFFF", size=12),
            )
        ]
    )
    fig.update_layout(
        height=230,
        margin=dict(l=12, r=12, t=14, b=36),
        paper_bgcolor=tokens["plotly_bg"],
        plot_bgcolor=tokens["plotly_bg"],
        font=dict(color=tokens["plotly_font"], family="Inter, sans-serif", size=12),
        xaxis=dict(
            type="category",
            showgrid=False,
            automargin=True,
            tickfont=dict(color=tokens["plotly_font"], size=12),
        ),
        yaxis=dict(
            range=[0, 105],
            gridcolor=tokens["plotly_grid"],
            tickfont=dict(color=tokens["plotly_font"]),
        ),
        bargap=0.42,
    )
    return fig


def render_qr_scanner(user: dict) -> None:
    """Render the real QR code upload, decode, and UPI parameter risk analysis page."""
    render_page_header(
        t("qr_title"),
        t("qr_subtitle"),
        badge_text="OpenCV QR Decoder",
    )

    if st.session_state.get("pref_show_tips", True):
        st.markdown(
            '<div class="us-card">'
            '<div class="us-card-title">📷 Safety &amp; Privacy Notice</div>'
            '<p class="us-card-subtitle" style="margin-bottom:0;">'
            'UPI Shield decodes QR images locally in memory without executing URLs, initiating payments, or asking for your UPI PIN/OTP. '
            'Note: A valid QR or UPI ID does <strong>not</strong> verify the receiver’s real-world identity.'
            '</p>'
            '</div>',
            unsafe_allow_html=True,
        )

    uploader_key = f"qr_file_uploader_{st.session_state.get('qr_uploader_version', 0)}"
    upload_col, preview_col = st.columns([1.05, 1])

    uploaded_file = None
    pil_image = None
    file_size_kb = 0.0

    with upload_col:
        with st.container(border=True):
            st.markdown(
                '<div class="us-card-title">📤 Upload QR Code Image</div>'
                '<div class="us-card-subtitle">Supported formats: PNG, JPG, JPEG, WEBP (max 5 MB).</div>',
                unsafe_allow_html=True,
            )

            uploaded_file = st.file_uploader(
                "Upload QR image",
                type=["png", "jpg", "jpeg", "webp"],
                accept_multiple_files=False,
                key=uploader_key,
                label_visibility="collapsed",
            )

            if uploaded_file is not None:
                raw_bytes = uploaded_file.getvalue()
                file_size_kb = len(raw_bytes) / 1024.0
                file_sig = (uploaded_file.name, len(raw_bytes))
                if st.session_state.get("qr_last_file_sig") != file_sig:
                    st.session_state["qr_last_file_sig"] = file_sig
                    st.session_state["qr_scan_result"] = None

                ok_img, pil_image, img_err = validate_uploaded_image(raw_bytes, uploaded_file.name)
                if not ok_img:
                    pil_image = None
                    st.error(img_err)

            act1, act2 = st.columns([1.5, 1])
            with act1:
                scan_clicked = st.button(
                    f"🔍 {t('btn_scan_qr')}",
                    key="qr_scan_btn",
                    type="primary",
                    width="stretch",
                )
            with act2:
                st.button(
                    f"🗑️ {t('btn_clear')}",
                    key="qr_clear_btn",
                    type="secondary",
                    width="stretch",
                    on_click=_reset_qr_uploader,
                )

            if scan_clicked:
                if uploaded_file is None or pil_image is None:
                    st.warning(t("err_no_qr"))
                else:
                    with st.spinner("Decoding QR code(s) and running risk analysis..."):
                        qr_res = analyze_qr_image(pil_image)

                    if not qr_res.get("decoded"):
                        st.error(qr_res.get("error", "Could not decode a QR code from this image."))
                    else:
                        # Check Threat Intelligence ONLY if a decoded QR item contains an HTTP/HTTPS URL
                        target_url = ""
                        for item in qr_res.get("items", []):
                            if item.get("is_upi_uri"):
                                emb = (item.get("upi_params") or {}).get("url", "")
                                if emb.lower().startswith(("http://", "https://")):
                                    target_url = emb
                                    break
                            elif (item.get("raw_data") or "").lower().startswith(("http://", "https://")):
                                target_url = item["raw_data"]
                                break

                        ti_res = (
                            check_all_threat_intel(target_url)
                            if target_url
                            else {
                                "queried": False,
                                "reason": "No HTTP/HTTPS URL found in decoded QR; standard UPI URI analysis applied.",
                                "services": {},
                            }
                        )

                        assessment = compute_risk_assessment(
                            findings=qr_res.get("findings", []),
                            threat_intel=ti_res,
                        )
                        expl = build_explanation(
                            assessment,
                            scan_type="QR Code",
                            lang=get_lang(),
                            passed_checks=qr_res.get("positive_observations", []),
                        )

                        upi_p = qr_res.get("upi_params") or {}
                        raw_data = qr_res["raw_data"]
                        display_target = upi_p.get("pa") or raw_data[:120]

                        try:
                            scan_id = save_scan(
                                user_id=int(user["id"]),
                                scan_type="QR Code",
                                target_input=display_target,
                                extracted_domain=upi_p.get("pa", ""),
                                risk_score=assessment["risk_score"],
                                risk_category=assessment["risk_category"],
                                explanation=expl["summary"],
                                details={
                                    "qr_count": qr_res.get("qr_count", 1),
                                    "raw_data": raw_data,
                                    "all_raw_data": qr_res.get("all_raw_data", [raw_data]),
                                    "is_upi_uri": qr_res.get("is_upi_uri", False),
                                    "upi_params": upi_p,
                                    "positive_observations": qr_res.get("positive_observations", []),
                                    "findings": assessment["findings"],
                                    "threat_intel": ti_res,
                                    "recommendations": expl["recommendations"],
                                },
                                analysis_source=assessment["analysis_source"],
                            )
                        except Exception:
                            scan_id = 0
                            st.warning("QR scan completed, but could not be saved to SQLite history.")

                        st.session_state["qr_scan_result"] = {
                            "scan_id": scan_id,
                            "qr": qr_res,
                            "assessment": assessment,
                            "explanation": expl,
                            "threat_intel": ti_res,
                        }

                        cat = assessment["risk_category"]
                        if cat == "High Risk":
                            st.error(f"🚨 {t('alert_high_risk')}")
                        elif cat == "Medium Risk":
                            st.warning(f"⚠️ {t('alert_medium_risk')}")
                        else:
                            st.info(f"ℹ️ {t('alert_no_threats')}")

    with preview_col:
        with st.container(border=True):
            st.markdown(
                '<div class="us-card-title">🖼️ Image Preview</div>'
                '<div class="us-card-subtitle">Verify image clarity before decoding.</div>',
                unsafe_allow_html=True,
            )

            if pil_image is not None and uploaded_file is not None:
                st.image(
                    pil_image,
                    caption=f"{uploaded_file.name} ({pil_image.width}×{pil_image.height} px · {file_size_kb:.1f} KB)",
                    width="stretch",
                )
            else:
                st.markdown(
                    '<div class="us-empty-state" style="padding:48px 20px;">'
                    '<div class="us-empty-icon">🖼️</div>'
                    '<div class="us-empty-title">No image uploaded yet</div>'
                    '<div class="us-empty-desc">Select a QR code image on the left to preview and decode it.</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )

    result = st.session_state.get("qr_scan_result")
    if result:
        qr_data = result["qr"]
        assessment = result["assessment"]
        expl = result["explanation"]
        score = int(assessment["risk_score"])
        category = assessment["risk_category"]
        accent = score_color(score)

        st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)
        with st.container(border=True):
            scan_badge = f"SCN-{result['scan_id']:04d}" if result["scan_id"] else "Not Saved"
            st.markdown(
                '<div class="us-result-header">'
                '<div>'
                f'<div class="us-card-title">📄 Decoded QR &amp; Risk Analysis · <span class="us-mono">{scan_badge}</span></div>'
                f'<div class="us-card-subtitle" style="margin-bottom:0;">Engine: {esc(assessment["analysis_source"])} · QR codes detected: {qr_data.get("qr_count", 1)}</div>'
                '</div>'
                f'<div>{status_badge_html(category)}</div>'
                '</div>',
                unsafe_allow_html=True,
            )

            st.markdown(
                '<div class="us-detail-grid">'
                '<div class="us-detail-item">'
                '<div class="us-detail-label">Risk Score &amp; Category</div>'
                f'<div class="us-detail-val" style="color:{accent};">{score} / 100 · {esc(translate_risk_category(category))}</div>'
                '</div>'
                '<div class="us-detail-item">'
                '<div class="us-detail-label">Payload Type</div>'
                f'<div class="us-detail-val">{esc(qr_data.get("payload_type", "QR Content"))}</div>'
                '</div>'
                '</div>',
                unsafe_allow_html=True,
            )

            st.progress(score / 100.0, text=f"Risk Meter: {score}/100 ({category})")
            st.plotly_chart(_build_qr_risk_breakdown_chart(assessment), width="stretch", config={"displayModeBar": False})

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

            for idx, item in enumerate(qr_data.get("items", []), start=1):
                if qr_data.get("qr_count", 1) > 1:
                    st.markdown(f"**Decoded QR #{idx}** ({esc(item['payload_type'])})")

                if item.get("is_upi_uri"):
                    p = item.get("upi_params") or {}
                    st.markdown(
                        '<div class="us-detail-grid">'
                        f'<div class="us-detail-item"><div class="us-detail-label">Payee Address (pa)</div><div class="us-detail-val us-mono">{esc(p.get("pa") or "—")}</div></div>'
                        f'<div class="us-detail-item"><div class="us-detail-label">Payee Name (pn)</div><div class="us-detail-val">{esc(p.get("pn") or "—")}</div></div>'
                        f'<div class="us-detail-item"><div class="us-detail-label">Amount (am) &amp; Currency (cu)</div><div class="us-detail-val">{esc(p.get("am") or "Not specified")} {esc(p.get("cu") or "INR")}</div></div>'
                        f'<div class="us-detail-item"><div class="us-detail-label">Note (tn) &amp; Ref (tr)</div><div class="us-detail-val">{esc(p.get("tn") or "—")} · {esc(p.get("tr") or "—")}</div></div>'
                        '</div>',
                        unsafe_allow_html=True,
                    )
                elif item.get("url_analysis") and item["url_analysis"].get("valid"):
                    ua = item["url_analysis"]
                    st.markdown(
                        '<div class="us-detail-grid">'
                        f'<div class="us-detail-item"><div class="us-detail-label">Extracted Domain</div><div class="us-detail-val us-mono">{esc(ua.get("domain") or "—")}</div></div>'
                        f'<div class="us-detail-item"><div class="us-detail-label">Scheme &amp; Length</div><div class="us-detail-val">{esc((ua.get("scheme") or "").upper())} · {ua.get("url_length", 0)} chars</div></div>'
                        '</div>',
                        unsafe_allow_html=True,
                    )

                st.markdown(
                    '<div class="us-detail-item" style="margin-bottom:10px;">'
                    '<div class="us-detail-label">Raw Decoded QR String</div>'
                    f'<div class="us-detail-val us-mono" style="font-size:0.83rem;">{esc(item.get("raw_data", ""))}</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )

            st.markdown(
                '<div class="us-detail-item" style="margin-bottom:12px;">'
                '<div class="us-detail-label">Assessment Summary</div>'
                f'<div style="font-size:0.89rem;color:var(--us-text-secondary);line-height:1.55;">{esc(expl["summary"])}</div>'
                f'<div style="font-size:0.78rem;color:var(--us-text-muted);margin-top:6px;">{esc(expl["disclaimer"])}</div>'
                '</div>',
                unsafe_allow_html=True,
            )

            findings = assessment.get("findings", [])
            positives = qr_data.get("positive_observations", [])
            ind_col, pos_col, rec_col = st.columns(3)
            with ind_col:
                if findings:
                    items_html = "".join(
                        f"<li><strong>{esc(f['title'])}</strong> (+{int(f['weight'])}) — {esc(f['detail'])}</li>"
                        for f in findings
                    )
                else:
                    items_html = "<li>No suspicious QR or UPI parameter anomalies detected.</li>"
                st.markdown(
                    '<div class="us-detail-item" style="height:100%;">'
                    '<div class="us-detail-label">Suspicious Indicators</div>'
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
                    '<div class="us-detail-label">Positive Observations</div>'
                    f'<ul class="us-list">{pos_html}</ul>'
                    '</div>',
                    unsafe_allow_html=True,
                )
            with rec_col:
                recs_html = "".join(f"<li>{esc(r)}</li>" for r in expl["recommendations"])
                st.markdown(
                    '<div class="us-detail-item" style="height:100%;border-left:3px solid #14B8A6;">'
                    '<div class="us-detail-label">Recommended Safety Actions</div>'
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
