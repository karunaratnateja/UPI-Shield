"""Security Insights educational page component for UPI Shield."""

from __future__ import annotations

from collections import Counter

import plotly.graph_objects as go
import streamlit as st

from components.common import COLORS, esc, get_theme_tokens, render_page_header, status_badge_html
from database.models import get_user_dashboard_stats, get_user_scans, get_user_scans_df
from ml.predict import get_model_status
from utils.translations import t

SCAM_CARDS: list[dict] = [
    {
        "title": "Fake Cashback Scams",
        "severity": "High Risk",
        "severity_cls": "us-badge-danger",
        "accent": "#DC2626",
        "bg": "rgba(220, 38, 38, 0.11)",
        "icon": "🎁",
        "summary": (
            "Scammers send tempting scratch-card messages, SMS alerts, or WhatsApp forwards "
            "claiming you won ₹500–₹10,000 cashback. Clicking the link opens a payment prompt "
            "that silently pulls money OUT of your account instead of depositing a reward."
        ),
        "red_flags": [
            "Countdown timers like 'Claim within 5 minutes or lose your reward'.",
            "Asking you to enter your UPI PIN to 'receive' cashback.",
            "Unofficial lookalike websites instead of your actual UPI app.",
        ],
        "tip": "Real cashback is credited automatically inside your official UPI app — you NEVER need to enter a PIN or open an external link to receive it.",
    },
    {
        "title": "Phishing Websites & Fake Payment Links",
        "severity": "High Risk",
        "severity_cls": "us-badge-danger",
        "accent": "#2563EB",
        "bg": "rgba(37, 99, 235, 0.11)",
        "icon": "🎣",
        "summary": (
            "Fraudulent websites disguised as trusted banks, courier companies, electricity boards, "
            "or KYC portals trick users into entering mobile numbers, OTPs, UPI PINs, or debit card details."
        ),
        "red_flags": [
            "Misspelled domain names (e.g., extra hyphens, odd endings like `.xyz` or `.top`).",
            "Threats such as 'Your account/SIM/electricity will be blocked tonight'.",
            "Shortened links sent from unknown personal phone numbers.",
        ],
        "tip": "Never log in or pay through links in urgent SMS/WhatsApp messages. Open your official bank or utility app directly instead.",
    },
    {
        "title": "QR Code Replacement Scams",
        "severity": "High Risk",
        "severity_cls": "us-badge-danger",
        "accent": "#F59E0B",
        "bg": "rgba(245, 158, 11, 0.13)",
        "icon": "📱",
        "summary": (
            "Fraudsters either send a QR code over chat claiming it will transfer money to you, "
            "or physically paste a tampered QR sticker over a real shopkeeper's payment stand."
        ),
        "red_flags": [
            "Online buyers on resale sites asking you to scan a QR code to 'accept payment'.",
            "A sticker that looks freshly glued over another QR code on a counter.",
            "Recipient name on your phone does NOT match the shop's name.",
        ],
        "tip": "Scanning a QR code and entering your UPI PIN ONLY sends money. Always read the payee name aloud and verify it with the merchant.",
    },
    {
        "title": "UPI Collect Request Scams",
        "severity": "Medium / High Risk",
        "severity_cls": "us-badge-warning",
        "accent": "#F59E0B",
        "bg": "rgba(245, 158, 11, 0.13)",
        "icon": "💸",
        "summary": (
            "Attackers send a 'Collect Request' (payment demand) disguised with misleading notes like "
            "'Refund Approved', 'Salary Credit', or 'Prize Transfer' hoping you tap Approve without reading carefully."
        ),
        "red_flags": [
            "Unexpected 'You have received a payment request' notification.",
            "Remarks such as 'Enter PIN to receive refund'.",
            "Caller rushing you on the phone to approve the notification quickly.",
        ],
        "tip": "Decline and block any collect request you did not expect. You never have to approve a request to receive a refund.",
    },
    {
        "title": "Fake Customer Support Scams",
        "severity": "High Risk",
        "severity_cls": "us-badge-danger",
        "accent": "#14B8A6",
        "bg": "rgba(20, 184, 166, 0.13)",
        "icon": "🎧",
        "summary": (
            "Scammers post fake 'helpline' numbers on search engines and social media comments. "
            "When victims call about a failed transaction, the caller convinces them to install "
            "screen-sharing apps (or dial forwarding codes) to steal OTPs and drain accounts."
        ),
        "red_flags": [
            "Support agent contacts you from a regular 10-digit mobile number.",
            "Asks you to install AnyDesk, TeamViewer, or similar remote-control apps.",
            "Requests a ₹1 or ₹10 'verification transfer' using your UPI PIN.",
        ],
        "tip": "Only use customer support numbers listed directly inside your official bank or UPI app — never trust helpline numbers from random web searches.",
    },
]


def _render_real_analytics(user: dict) -> None:
    """Render live SQLite risk analytics and ML availability without fabricated stats."""
    user_id = int(user["id"])
    stats = get_user_dashboard_stats(user_id)
    scans = get_user_scans(user_id)
    scans_df = get_user_scans_df(user_id)
    ml_status = get_model_status()
    tokens = get_theme_tokens()

    st.markdown("### 📊 Your Detection Analytics *(Live Database)*")
    m1, m2, m3 = st.columns(3)
    with m1:
        st.markdown(
            '<div class="us-detail-item">'
            '<div class="us-detail-label">Rule-Based Engine</div>'
            '<div class="us-detail-val" style="color:var(--us-safe-text);">Active (URL + UPI + QR Rules)</div>'
            '</div>',
            unsafe_allow_html=True,
        )
    with m2:
        ml_color = "var(--us-safe-text)" if ml_status["available"] else "var(--us-warning-text)"
        st.markdown(
            '<div class="us-detail-item">'
            '<div class="us-detail-label">ML Classification Status</div>'
            f'<div class="us-detail-val" style="color:{ml_color};">{esc(ml_status["status"])}</div>'
            '</div>',
            unsafe_allow_html=True,
        )
    with m3:
        st.markdown(
            '<div class="us-detail-item">'
            '<div class="us-detail-label">Recorded Scans (Private)</div>'
            f'<div class="us-detail-val">{stats["total_scans"]} Total · {stats["high_risk_scans"]} High Risk</div>'
            '</div>',
            unsafe_allow_html=True,
        )

    if not scans:
        st.info("No scans recorded for your account yet. Run a UPI Link or QR scan to see live risk trends and common indicators.")
        return

    c_left, c_right = st.columns(2)
    with c_left:
        with st.container(border=True):
            st.markdown('<div class="us-card-title">🎯 Risk Category Distribution</div>', unsafe_allow_html=True)
            fig_dist = go.Figure(
                data=[
                    go.Bar(
                        x=["Low Risk", "Medium Risk", "High Risk"],
                        y=[stats["low_risk_scans"], stats["medium_risk_scans"], stats["high_risk_scans"]],
                        marker_color=[COLORS["safe"], COLORS["warning"], COLORS["danger"]],
                        text=[stats["low_risk_scans"], stats["medium_risk_scans"], stats["high_risk_scans"]],
                        textposition="auto",
                    )
                ]
            )
            fig_dist.update_layout(
                height=250,
                margin=dict(l=12, r=12, t=12, b=34),
                paper_bgcolor=tokens["plotly_bg"],
                plot_bgcolor=tokens["plotly_bg"],
                font=dict(color=tokens["plotly_font"], family="Inter, sans-serif", size=12),
                xaxis=dict(type="category", showgrid=False, automargin=True, tickfont=dict(color=tokens["plotly_font"], size=12)),
                yaxis=dict(gridcolor=tokens["plotly_grid"], tickfont=dict(color=tokens["plotly_font"]), dtick=1),
            )
            st.plotly_chart(fig_dist, width="stretch", config={"displayModeBar": False})

    with c_right:
        with st.container(border=True):
            st.markdown('<div class="us-card-title">📈 Risk Score Trend</div>', unsafe_allow_html=True)
            ordered = scans_df.iloc[::-1]
            fig_trend = go.Figure(
                data=[
                    go.Scatter(
                        x=ordered["Scan ID"],
                        y=ordered["Risk Score"],
                        mode="lines+markers",
                        line=dict(color=COLORS["secondary"], width=2.5),
                        marker=dict(size=7, color=COLORS["accent"]),
                    )
                ]
            )
            fig_trend.update_layout(
                height=240,
                margin=dict(l=8, r=8, t=12, b=8),
                paper_bgcolor=tokens["plotly_bg"],
                plot_bgcolor=tokens["plotly_bg"],
                font=dict(color=tokens["plotly_font"], family="Inter, sans-serif", size=12),
                xaxis=dict(showgrid=False, tickfont=dict(color=tokens["plotly_font"])),
                yaxis=dict(range=[0, 105], gridcolor=tokens["plotly_grid"], tickfont=dict(color=tokens["plotly_font"])),
            )
            st.plotly_chart(fig_trend, width="stretch", config={"displayModeBar": False})

    ind_counts: Counter[str] = Counter()
    for s in scans:
        for f in (s.get("details") or {}).get("findings", []):
            title = str(f.get("title") or "").strip()
            if title:
                ind_counts[title] += 1

    col_ind, col_hr = st.columns(2)
    with col_ind:
        with st.container(border=True):
            st.markdown('<div class="us-card-title">🚩 Most Common Suspicious Indicators</div>', unsafe_allow_html=True)
            if ind_counts:
                items = "".join(
                    f"<li><strong>{esc(name)}</strong> — {cnt} occurrence(s)</li>"
                    for name, cnt in ind_counts.most_common(5)
                )
                st.markdown(f'<ul class="us-list">{items}</ul>', unsafe_allow_html=True)
            else:
                st.caption("No suspicious indicators triggered in your scans so far.")

    with col_hr:
        with st.container(border=True):
            st.markdown('<div class="us-card-title">🚨 Recent High-Risk Detections</div>', unsafe_allow_html=True)
            high_risk = [s for s in scans if s["risk_category"] == "High Risk"][:4]
            if high_risk:
                for hr in high_risk:
                    st.markdown(
                        f'<div style="padding:6px 0;border-bottom:1px solid var(--us-border);font-size:0.84rem;">'
                        f'<strong class="us-mono">SCN-{hr["id"]:04d}</strong> · {status_badge_html(hr["risk_category"])} '
                        f'<span class="us-mono">({int(hr["risk_score"])}/100)</span><br/>'
                        f'<span style="color:var(--us-text-secondary);word-break:break-all;">{esc(hr["target_input"][:90])}</span>'
                        f'</div>',
                        unsafe_allow_html=True,
                    )
            else:
                st.caption("No High Risk detections recorded for your account.")

    # Real Threat Intelligence Statistics (only from actual saved API results)
    ti_ok_checks = 0
    ti_threats_found = 0
    ti_clean_checks = 0
    ti_unavailable_checks = 0
    for s in scans:
        ti = (s.get("details") or {}).get("threat_intel") or {}
        for svc_res in (ti.get("services") or {}).values():
            st_val = svc_res.get("status")
            if st_val == "ok":
                ti_ok_checks += 1
                if svc_res.get("flagged"):
                    ti_threats_found += 1
                else:
                    ti_clean_checks += 1
            else:
                ti_unavailable_checks += 1

    with st.container(border=True):
        st.markdown('<div class="us-card-title">🌐 Live Threat Intelligence Statistics *(Actual API Results)*</div>', unsafe_allow_html=True)
        t1, t2, t3, t4 = st.columns(4)
        t1.metric("Completed API Checks", ti_ok_checks)
        t2.metric("Known Threats Detected", ti_threats_found)
        t3.metric("No Known Threat Found", ti_clean_checks)
        t4.metric("Unavailable / Unconfigured", ti_unavailable_checks)


def render_security_insights(user: dict | None = None) -> None:
    """Render live DB analytics + educational fraud awareness cards and safety tips."""
    render_page_header(
        t("insights_title"),
        t("insights_subtitle"),
        badge_text="Analytics & Education",
    )

    if user is not None:
        _render_real_analytics(user)
        st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)

    st.markdown(
        '<div class="us-hero" style="padding:20px 24px;">'
        '<div>'
        '<div class="us-hero-kicker">🛡️ Golden Rule of UPI Safety</div>'
        '<h2 class="us-hero-title" style="font-size:1.35rem;">Your UPI PIN is ONLY for SENDING money — never for receiving it.</h2>'
        '<p class="us-hero-subtitle" style="font-size:0.91rem;">If anyone sends a link, QR code, or collect request saying you must enter your PIN to claim cashback, a refund, or a payment, stop immediately.</p>'
        '</div>'
        '</div>',
        unsafe_allow_html=True,
    )

    filter_choice = st.radio(
        "Filter scam guides",
        options=["All Scams (5)", "Links & Messages", "QR & Requests", "Support & Impersonation"],
        horizontal=True,
        key="insights_filter_radio",
    )

    if filter_choice == "Links & Messages":
        visible_cards = [SCAM_CARDS[0], SCAM_CARDS[1]]
    elif filter_choice == "QR & Requests":
        visible_cards = [SCAM_CARDS[2], SCAM_CARDS[3]]
    elif filter_choice == "Support & Impersonation":
        visible_cards = [SCAM_CARDS[4]]
    else:
        visible_cards = SCAM_CARDS

    for idx in range(0, len(visible_cards), 2):
        row_items = visible_cards[idx : idx + 2]
        cols = st.columns(2 if len(row_items) == 2 else 1)
        for col, card in zip(cols, row_items):
            with col:
                st.markdown(
                    f'<div class="us-insight-card" style="--insight-accent:{card["accent"]};--insight-bg:{card["bg"]};">'
                    '<div class="us-insight-top">'
                    f'<div class="us-insight-icon">{card["icon"]}</div>'
                    f'<span class="us-badge {card["severity_cls"]}">{esc(card["severity"])}</span>'
                    '</div>'
                    f'<div class="us-insight-title">{esc(card["title"])}</div>'
                    f'<p class="us-insight-body">{esc(card["summary"])}</p>'
                    '<div class="us-tip-box">'
                    f'<strong>Safe Practice:</strong> {esc(card["tip"])}'
                    '</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )
                with st.expander(f"🔎 Warning signs: {card['title']}", expanded=False):
                    for flag in card["red_flags"]:
                        st.markdown(f"- 🚩 {flag}")

    st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)

    col_before, col_after = st.columns(2)
    with col_before:
        st.markdown("### ✅ Safety Tips Before Making Payments")
        for title, desc in [
            ("Verify Recipient Name", "Always read the verified name shown on your UPI app right before entering your PIN."),
            ("Inspect Links & QRs First", "Scan unfamiliar payment URLs and QR screenshots in UPI Shield before opening them."),
            ("Never Share OTP or PIN", "No bank employee, government official, or app agent will ever ask for your PIN or OTP."),
            ("Skip Screen-Sharing Apps", "Decline requests to install AnyDesk/TeamViewer during any payment or refund call."),
        ]:
            st.markdown(
                '<div class="us-step-card">'
                f'<div class="us-step-title">✅ {esc(title)}</div>'
                f'<p class="us-step-desc">{esc(desc)}</p>'
                '</div>',
                unsafe_allow_html=True,
            )

    with col_after:
        st.markdown("### 🚨 Steps to Take After Suspected Fraud")
        for num, title, desc in [
            ("1", "Call 1930 Immediately", "Report unauthorized UPI transactions to India’s National Cybercrime Helpline (1930) within the golden hour."),
            ("2", "File at cybercrime.gov.in", "Submit transaction ID, UPI ID, screenshots, and timestamps on the official portal."),
            ("3", "Alert Your Bank & UPI App", "Contact your bank’s fraud desk immediately to freeze compromised accounts or dispute the transfer."),
            ("4", "Secure Your Device", "Uninstall unknown APKs or remote-access tools and change your UPI PIN and banking passwords."),
        ]:
            st.markdown(
                '<div class="us-step-card">'
                f'<div class="us-step-num" style="background:#DC2626;">{num}</div>'
                f'<div class="us-step-title">{esc(title)}</div>'
                f'<p class="us-step-desc">{esc(desc)}</p>'
                '</div>',
                unsafe_allow_html=True,
            )
