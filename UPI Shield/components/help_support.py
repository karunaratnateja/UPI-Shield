"""Help & Support page component for UPI Shield."""

from __future__ import annotations

import plotly.graph_objects as go
import streamlit as st

from components.common import COLORS, esc, get_theme_tokens, navigate_to, render_page_header
from utils.translations import t


def _build_risk_scale_chart() -> go.Figure:
    tokens = get_theme_tokens()
    fig = go.Figure()

    fig.add_trace(
        go.Bar(
            y=["Risk Scale"],
            x=[30],
            name="Low Risk (0–29)",
            orientation="h",
            marker=dict(color=COLORS["safe"]),
            text=["0–29 · Low Risk"],
            textposition="inside",
            insidetextanchor="middle",
            textfont=dict(color="#FFFFFF", size=13, family="Inter, sans-serif"),
            hovertemplate="<b>Low Risk</b><br>Score Range: 0 – 29<extra></extra>",
        )
    )
    fig.add_trace(
        go.Bar(
            y=["Risk Scale"],
            x=[40],
            name="Medium Risk (30–69)",
            orientation="h",
            marker=dict(color=COLORS["warning"]),
            text=["30–69 · Medium Risk"],
            textposition="inside",
            insidetextanchor="middle",
            textfont=dict(color="#FFFFFF", size=13, family="Inter, sans-serif"),
            hovertemplate="<b>Medium Risk</b><br>Score Range: 30 – 69<extra></extra>",
        )
    )
    fig.add_trace(
        go.Bar(
            y=["Risk Scale"],
            x=[30],
            name="High Risk (70–100)",
            orientation="h",
            marker=dict(color=COLORS["danger"]),
            text=["70–100 · High Risk"],
            textposition="inside",
            insidetextanchor="middle",
            textfont=dict(color="#FFFFFF", size=13, family="Inter, sans-serif"),
            hovertemplate="<b>High Risk</b><br>Score Range: 70 – 100<extra></extra>",
        )
    )

    fig.update_layout(
        barmode="stack",
        height=115,
        margin=dict(l=8, r=8, t=10, b=28),
        paper_bgcolor=tokens["plotly_bg"],
        plot_bgcolor=tokens["plotly_bg"],
        showlegend=False,
        xaxis=dict(
            range=[0, 100],
            tickvals=[0, 29, 69, 100],
            tickfont=dict(color=tokens["plotly_font"], size=12),
            showgrid=False,
        ),
        yaxis=dict(showticklabels=False, showgrid=False),
    )
    return fig


def render_help_support() -> None:
    """Render user guides, risk score legend, FAQs, and UPI safety support info."""
    render_page_header(
        t("help_title"),
        t("help_subtitle"),
        badge_text="User Guide",
    )

    tab_link, tab_qr = st.tabs(["🔗 How to Scan a UPI Link", "📷 How to Scan a QR Code"])

    with tab_link:
        s1, s2, s3 = st.columns(3)
        steps_link = [
            ("1", "Copy the Link Carefully", "Copy the suspicious URL or `upi://` string without opening it in your browser."),
            ("2", "Run Safe Analysis", "Paste it into Scan UPI Link and click Scan Link. UPI Shield never fetches or visits the URL."),
            ("3", "Review Score & Signals", "Check the 0–100 risk score, detected warning signs, threat intel status, and safety advice."),
        ]
        for col, (num, title, desc) in zip([s1, s2, s3], steps_link):
            with col:
                st.markdown(
                    '<div class="us-step-card">'
                    f'<div class="us-step-num">{num}</div>'
                    f'<div class="us-step-title">{esc(title)}</div>'
                    f'<p class="us-step-desc">{esc(desc)}</p>'
                    '</div>',
                    unsafe_allow_html=True,
                )
        st.button(
            f"Open {t('nav_link_scanner')} →",
            key="help_goto_link",
            type="primary",
            on_click=navigate_to,
            args=("link_scanner",),
        )

    with tab_qr:
        q1, q2, q3 = st.columns(3)
        steps_qr = [
            ("1", "Save or Screenshot QR", "Capture the QR code as a PNG, JPG, JPEG, or WEBP image (max 5 MB)."),
            ("2", "Upload & Decode", "Upload it on Scan QR Code. OpenCV decodes the QR and extracts `pa`, `pn`, `am`, `cu`, and `tn`."),
            ("3", "Inspect Risk Breakdown", "Verify payee name, check for deceptive notes or embedded URLs, and review recommendations."),
        ]
        for col, (num, title, desc) in zip([q1, q2, q3], steps_qr):
            with col:
                st.markdown(
                    '<div class="us-step-card">'
                    f'<div class="us-step-num" style="background:#14B8A6;">{num}</div>'
                    f'<div class="us-step-title">{esc(title)}</div>'
                    f'<p class="us-step-desc">{esc(desc)}</p>'
                    '</div>',
                    unsafe_allow_html=True,
                )
        st.button(
            f"Open {t('nav_qr_scanner')} →",
            key="help_goto_qr",
            type="primary",
            on_click=navigate_to,
            args=("qr_scanner",),
        )

    st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)

    with st.container(border=True):
        st.markdown(
            '<div class="us-card-title">📊 Understanding Risk Scores (0 – 100)</div>'
            '<div class="us-card-subtitle">Risk scores measure heuristic, threat-intel, and ML indicators — not a confirmed legal fraud verdict:</div>',
            unsafe_allow_html=True,
        )
        st.plotly_chart(_build_risk_scale_chart(), width="stretch", config={"displayModeBar": False})
        r1, r2, r3 = st.columns(3)
        with r1:
            st.markdown(
                '<div class="us-detail-item" style="border-top:3px solid #16A34A;">'
                '<div class="us-detail-label" style="color:var(--us-safe-text);">0 – 29 · Low Risk</div>'
                '<div style="font-size:0.85rem;color:var(--us-text-secondary);line-height:1.48;">'
                'No major red flags detected. Still verify the recipient name before paying.'
                '</div></div>',
                unsafe_allow_html=True,
            )
        with r2:
            st.markdown(
                '<div class="us-detail-item" style="border-top:3px solid #F59E0B;">'
                '<div class="us-detail-label" style="color:var(--us-warning-text);">30 – 69 · Medium Risk</div>'
                '<div style="font-size:0.85rem;color:var(--us-text-secondary);line-height:1.48;">'
                'Suspicious traits present. Pause and verify the source independently.'
                '</div></div>',
                unsafe_allow_html=True,
            )
        with r3:
            st.markdown(
                '<div class="us-detail-item" style="border-top:3px solid #DC2626;">'
                '<div class="us-detail-label" style="color:var(--us-danger-text);">70 – 100 · High Risk</div>'
                '<div style="font-size:0.85rem;color:var(--us-text-secondary);line-height:1.48;">'
                'Strong phishing or scam indicators. Do NOT pay or enter your UPI PIN.'
                '</div></div>',
                unsafe_allow_html=True,
            )

    st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)

    faq_col, tip_col = st.columns([1.45, 1])
    with faq_col:
        st.markdown("### Frequently Asked Questions")
        faqs = [
            (
                "Does UPI Shield open or visit the URLs I scan?",
                "No. URL analysis is strictly static and SSRF-safe. Optional threat intelligence lookups only query reputation APIs (Google Safe Browsing, URLhaus, VirusTotal) when API keys are configured in `.env`.",
            ),
            (
                "Is my scan history private?",
                "Yes. Every scan and fraud report is stored in SQLite scoped strictly to your authenticated user ID.",
            ),
            (
                "Why does ML Status say 'Training Pending'?",
                "UPI Shield refuses to fabricate datasets or fake accuracy numbers. Once you place a labelled CSV dataset at `data/datasets/url_fraud_dataset.csv` and run `python ml/train_model.py`, the trained Random Forest classifier activates automatically.",
            ),
            (
                "What happens if external Threat Intelligence API keys are missing?",
                "UPI Shield continues working smoothly using its local rule-based URL/QR security engine and clearly shows which external APIs are unconfigured or unavailable.",
            ),
        ]
        for question, answer in faqs:
            with st.expander(question, expanded=False):
                st.write(answer)

    with tip_col:
        st.markdown("### Important UPI Safety Tips")
        st.markdown(
            '<div class="us-card">'
            '<ul class="us-list">'
            '<li><strong>PIN = Pay:</strong> Enter your UPI PIN only when sending money — never to receive refunds or cashback.</li>'
            '<li><strong>Check the Name:</strong> Confirm the payee’s registered name inside your UPI app before tapping Pay.</li>'
            '<li><strong>Reject Stranger Requests:</strong> Decline unexpected UPI collect requests immediately.</li>'
            '<li><strong>Avoid Screen Sharing:</strong> Uninstall remote-access tools if a caller asks you to share your screen.</li>'
            '</ul>'
            '<div class="us-tip-box" style="margin-top:12px;">'
            '<strong>Real Fraud Helpline (India):</strong> Call <strong>1930</strong> or report online at <strong>cybercrime.gov.in</strong>.'
            '</div>'
            '</div>',
            unsafe_allow_html=True,
        )
