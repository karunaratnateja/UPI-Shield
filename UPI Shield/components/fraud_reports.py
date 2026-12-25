"""SQLite-backed Fraud Reporting page component for UPI Shield."""

from __future__ import annotations

import datetime as dt

import streamlit as st

from components.common import EVIDENCE_DIR, esc, render_page_header
from database.models import (
    create_fraud_report,
    delete_user_fraud_report,
    get_user_fraud_reports,
)
from utils.translations import t
from utils.validators import normalize_and_validate_url, save_evidence_image, validate_upi_id

REPORT_CATEGORIES = [
    "Phishing Link",
    "Fake Cashback Scam",
    "Fake QR Code",
    "UPI Collect Request Scam",
    "Fake Customer Support Scam",
    "KYC / Impersonation Scam",
    "Other Suspicious Activity",
]


def render_fraud_reports(user: dict) -> None:
    """Render the Fraud Reporting form and user's persistent SQLite report log."""
    user_id = int(user["id"])

    render_page_header(
        t("reports_title"),
        t("reports_subtitle"),
        badge_text="SQLite Report Log",
    )

    form_col, guide_col = st.columns([1.45, 1])

    with form_col:
        with st.form("fraud_report_form", clear_on_submit=True):
            st.markdown(
                '<div class="us-card-title">🚩 Submit Incident Details</div>'
                '<div class="us-card-subtitle">Reports are logged with status <strong>Submitted</strong> for review (not automatically marked confirmed fraud).</div>',
                unsafe_allow_html=True,
            )

            upi_input = st.text_input(
                "Suspicious UPI ID (optional if URL provided)",
                placeholder="e.g., scammer.cashback@ybl",
                key="report_upi_input",
            )
            url_input = st.text_input(
                "Suspicious URL (optional if UPI ID provided)",
                placeholder="e.g., https://fake-cashback.example/claim",
                key="report_url_input",
            )

            row1, row2 = st.columns(2)
            with row1:
                category = st.selectbox(
                    "Report Category *",
                    options=REPORT_CATEGORIES,
                    key="report_category_input",
                )
            with row2:
                incident_date = st.date_input(
                    "Date Observed",
                    value=dt.date.today(),
                    max_value=dt.date.today(),
                    key="report_date_input",
                )

            payment_status = st.radio(
                "Did you send money to this link / UPI ID?",
                options=["No, I avoided it", "Attempted / Pending", "Yes, payment was made"],
                horizontal=True,
                key="report_payment_status",
            )

            description = st.text_area(
                "Fraud Description *",
                placeholder="Describe what happened (message received, promised cashback, urgency tactics, etc.).",
                height=120,
                key="report_description_input",
            )

            evidence_file = st.file_uploader(
                "Supporting Screenshot / Evidence (optional, PNG/JPG/WEBP, max 5 MB)",
                type=["png", "jpg", "jpeg", "webp"],
                accept_multiple_files=False,
                key="report_evidence_uploader",
            )

            submitted = st.form_submit_button(
                f"📨 {t('btn_submit_report')}",
                type="primary",
                width="stretch",
            )

        if submitted:
            clean_upi = (upi_input or "").strip()
            clean_url = (url_input or "").strip()
            clean_desc = (description or "").strip()

            if not clean_upi and not clean_url:
                st.error("Please provide at least a **Suspicious UPI ID** or a **Suspicious URL**.")
            elif clean_upi and not validate_upi_id(clean_upi)[0]:
                st.error(validate_upi_id(clean_upi)[1])
            elif clean_url and not normalize_and_validate_url(clean_url)[0]:
                st.error(normalize_and_validate_url(clean_url)[2])
            elif len(clean_desc) < 10:
                st.warning("Please provide a **Fraud Description** of at least 10 characters.")
            else:
                evidence_name = ""
                upload_err = ""
                if evidence_file is not None:
                    ok_save, evidence_name, upload_err = save_evidence_image(
                        evidence_file.getvalue(),
                        evidence_file.name,
                        EVIDENCE_DIR,
                    )
                    if not ok_save:
                        st.error(upload_err)

                if not upload_err:
                    report_id = create_fraud_report(
                        user_id=user_id,
                        suspicious_upi_id=clean_upi,
                        suspicious_url=clean_url,
                        category=category,
                        description=clean_desc,
                        incident_date=str(incident_date),
                        payment_status=payment_status,
                        evidence_filename=evidence_name,
                    )
                    st.success(
                        f"✅ Report **RPT-{report_id:04d}** saved with status **Submitted**."
                    )
                    if payment_status == "Yes, payment was made":
                        st.warning(
                            "⚠️ If you experienced real financial loss in India, immediately contact your bank "
                            "and call **1930** or report at **cybercrime.gov.in**."
                        )

    with guide_col:
        st.markdown(
            '<div class="us-card">'
            '<div class="us-card-title">📋 Reporting Guidelines</div>'
            '<ul class="us-list">'
            '<li><strong>Provide UPI ID or URL:</strong> Include the exact handle or link without opening it.</li>'
            '<li><strong>Status Workflow:</strong> Reports start as <em>Submitted</em>, then move to <em>Under Review</em> or <em>Resolved</em>.</li>'
            '<li><strong>Never share secrets:</strong> Never include OTPs, passwords, CVVs, or your UPI PIN.</li>'
            '</ul>'
            '</div>'
            '<div class="us-card" style="border-left:4px solid #DC2626;">'
            '<div class="us-card-title">🆘 Emergency Cybercrime Helpline</div>'
            '<ul class="us-list">'
            '<li>Dial <strong>1930</strong> (India National Cybercrime Helpline)</li>'
            '<li>File an official complaint at <strong>cybercrime.gov.in</strong></li>'
            '<li>Notify your bank &amp; UPI app immediately to request a dispute/freeze.</li>'
            '</ul>'
            '</div>',
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)
    st.markdown("### Your Submitted Reports")

    reports = get_user_fraud_reports(user_id)
    if not reports:
        st.markdown(
            '<div class="us-empty-state" style="padding:26px 18px;">'
            '<div class="us-empty-icon">📭</div>'
            '<div class="us-empty-title">No fraud reports submitted yet</div>'
            '<div class="us-empty-desc">Use the form above to submit a suspicious UPI ID or URL.</div>'
            '</div>',
            unsafe_allow_html=True,
        )
    else:
        for rep in reports:
            status_val = rep["status"]
            badge_cls = (
                "us-badge-safe"
                if status_val == "Resolved"
                else ("us-badge-warning" if status_val == "Under Review" else "us-badge-neutral")
            )
            target_display = " | ".join(
                x for x in [rep.get("suspicious_upi_id"), rep.get("suspicious_url")] if x
            )
            with st.container(border=True):
                h_col, d_col = st.columns([4, 1])
                with h_col:
                    st.markdown(
                        f'<strong class="us-mono">RPT-{rep["id"]:04d}</strong> · {esc(rep["category"])} &nbsp; '
                        f'<span class="us-badge {badge_cls}">{esc(status_val)}</span>',
                        unsafe_allow_html=True,
                    )
                with d_col:
                    if st.button("🗑️ Delete", key=f"del_report_{rep['id']}", type="secondary", width="stretch"):
                        if delete_user_fraud_report(user_id, int(rep["id"])):
                            st.rerun()

                st.markdown(
                    '<div class="us-detail-grid" style="margin-top:8px;margin-bottom:8px;">'
                    f'<div class="us-detail-item"><div class="us-detail-label">Reported UPI ID / URL</div><div class="us-detail-val us-mono">{esc(target_display)}</div></div>'
                    f'<div class="us-detail-item"><div class="us-detail-label">Observed · Submitted</div><div class="us-detail-val">{esc(rep.get("incident_date") or "")} · {esc(rep["created_at"])}</div></div>'
                    '</div>'
                    f'<div style="font-size:0.88rem;color:var(--us-text-secondary);">{esc(rep["description"])}</div>',
                    unsafe_allow_html=True,
                )
                if rep.get("evidence_filename"):
                    ev_path = EVIDENCE_DIR / rep["evidence_filename"]
                    if ev_path.exists():
                        with st.expander("🖼️ View Attached Evidence"):
                            st.image(str(ev_path), width=320)
