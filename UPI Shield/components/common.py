"""Shared branding, theme configuration, UI helpers, and session state for UPI Shield."""

from __future__ import annotations

import base64
import html
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from utils.translations import get_awareness_tips, t, translate_risk_category

# ---------------------------------------------------------------------------
# Branding Constants
# ---------------------------------------------------------------------------
APP_NAME = "UPI Shield"
APP_TAGLINE = "Scan Smart. Stay Safe. Pay Securely."
APP_DESCRIPTION = (
    "An AI-powered security platform designed to help users identify "
    "potentially fraudulent UPI payment links and QR codes before making payments."
)
APP_VERSION = "2.0.0"
APP_STAGE = "Full-Stack Security Platform"

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = PROJECT_ROOT / "assets"
STYLES_PATH = ASSETS_DIR / "styles.css"
LOGO_PATH = ASSETS_DIR / "logo.svg"
EVIDENCE_DIR = PROJECT_ROOT / "data" / "evidence"

COLORS = {
    "primary": "#101B2D",
    "secondary": "#2563EB",
    "accent": "#14B8A6",
    "background": "#F5F7FB",
    "cards": "#FFFFFF",
    "safe": "#16A34A",
    "warning": "#F59E0B",
    "danger": "#DC2626",
}

NAV_PAGES: list[dict[str, str]] = [
    {"id": "dashboard", "label_key": "nav_dashboard", "icon": "📊", "group": "MAIN"},
    {"id": "link_scanner", "label_key": "nav_link_scanner", "icon": "🔗", "group": "MAIN"},
    {"id": "qr_scanner", "label_key": "nav_qr_scanner", "icon": "📷", "group": "MAIN"},
    {"id": "scan_history", "label_key": "nav_scan_history", "icon": "🕒", "group": "ACTIVITY"},
    {"id": "fraud_reports", "label_key": "nav_fraud_reports", "icon": "🚩", "group": "ACTIVITY"},
    {"id": "security_insights", "label_key": "nav_security_insights", "icon": "🎓", "group": "LEARN"},
    {"id": "settings", "label_key": "nav_settings", "icon": "⚙️", "group": "SYSTEM"},
    {"id": "help_support", "label_key": "nav_help_support", "icon": "❓", "group": "SYSTEM"},
]

VALID_PAGE_IDS = {p["id"] for p in NAV_PAGES}

THEME_TOKENS: dict[str, dict[str, str]] = {
    "Light": {
        "bg": "#F5F7FB",
        "card": "#FFFFFF",
        "card_hover": "#F8FAFF",
        "surface_alt": "#EEF2F9",
        "input_bg": "#FFFFFF",
        "text": "#101B2D",
        "text_secondary": "#475569",
        "text_muted": "#64748B",
        "border": "#E2E8F0",
        "shadow": "0 2px 10px rgba(16, 27, 45, 0.05)",
        "shadow_sm": "0 1px 4px rgba(16, 27, 45, 0.04)",
        "shadow_hover": "0 8px 24px rgba(16, 27, 45, 0.09)",
        "accent_soft": "rgba(20, 184, 166, 0.12)",
        "accent_text": "#0F766E",
        "accent_border": "rgba(20, 184, 166, 0.35)",
        "info_soft": "rgba(37, 99, 235, 0.07)",
        "info_border": "rgba(37, 99, 235, 0.22)",
        "safe_text": "#15803D",
        "warning_text": "#B45309",
        "danger_text": "#B91C1C",
        "secondary_text": "#1D4ED8",
        "plotly_font": "#101B2D",
        "plotly_grid": "#E2E8F0",
        "plotly_bg": "rgba(0,0,0,0)",
    },
    "Dark": {
        "bg": "#0B1220",
        "card": "#131F33",
        "card_hover": "#1A2942",
        "surface_alt": "#0F1A2C",
        "input_bg": "#0F1A2C",
        "text": "#F1F5F9",
        "text_secondary": "#CBD5E1",
        "text_muted": "#94A3B8",
        "border": "#24344D",
        "shadow": "0 4px 16px rgba(0, 0, 0, 0.30)",
        "shadow_sm": "0 2px 6px rgba(0, 0, 0, 0.24)",
        "shadow_hover": "0 10px 28px rgba(0, 0, 0, 0.42)",
        "accent_soft": "rgba(20, 184, 166, 0.16)",
        "accent_text": "#5EEAD4",
        "accent_border": "rgba(20, 184, 166, 0.38)",
        "info_soft": "rgba(37, 99, 235, 0.14)",
        "info_border": "rgba(96, 165, 250, 0.30)",
        "safe_text": "#4ADE80",
        "warning_text": "#FBBF24",
        "danger_text": "#F87171",
        "secondary_text": "#60A5FA",
        "plotly_font": "#E2E8F0",
        "plotly_grid": "#24344D",
        "plotly_bg": "rgba(0,0,0,0)",
    },
}


def init_session_state() -> None:
    """Initialize all Streamlit session state defaults safely."""
    defaults: dict[str, Any] = {
        "is_authenticated": False,
        "auth_user": None,
        "active_page": "dashboard",
        "sidebar_collapsed": False,
        "theme": "Light",
        "language": "en",
        "show_login_pw": False,
        "show_signup_pw": False,
        "show_signup_confirm": False,
        "pref_high_risk_alerts": True,
        "pref_compact_tables": False,
        "pref_show_tips": True,
        "link_url_input": "",
        "link_scan_result": None,
        "qr_uploader_version": 0,
        "qr_scan_result": None,
        "qr_last_file_sig": None,
        "hist_search": "",
        "hist_type": "All",
        "hist_result": "All",
        "hist_sort": "Newest First",
        "hist_selected_scan_id": None,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def navigate_to(page_id: str) -> None:
    """Callback-safe helper to switch the active page."""
    if page_id in VALID_PAGE_IDS:
        st.session_state["active_page"] = page_id


def get_theme_tokens() -> dict[str, str]:
    """Return active theme CSS/Plotly tokens."""
    theme = st.session_state.get("theme", "Light")
    return THEME_TOKENS.get(theme, THEME_TOKENS["Light"])


def load_logo_data_uri() -> str:
    """Read local SVG logo as a base64 data URI."""
    if LOGO_PATH.exists():
        raw = LOGO_PATH.read_bytes()
        encoded = base64.b64encode(raw).decode("ascii")
        return f"data:image/svg+xml;base64,{encoded}"
    return ""


def inject_styles() -> None:
    """Inject active theme CSS variables and assets/styles.css."""
    tokens = get_theme_tokens()
    css_vars = f"""
:root {{
    --us-bg: {tokens['bg']};
    --us-card: {tokens['card']};
    --us-card-hover: {tokens['card_hover']};
    --us-surface-alt: {tokens['surface_alt']};
    --us-input-bg: {tokens['input_bg']};
    --us-text: {tokens['text']};
    --us-text-secondary: {tokens['text_secondary']};
    --us-text-muted: {tokens['text_muted']};
    --us-border: {tokens['border']};
    --us-shadow: {tokens['shadow']};
    --us-shadow-sm: {tokens['shadow_sm']};
    --us-shadow-hover: {tokens['shadow_hover']};
    --us-accent-soft: {tokens['accent_soft']};
    --us-accent-text: {tokens['accent_text']};
    --us-accent-border: {tokens['accent_border']};
    --us-info-soft: {tokens['info_soft']};
    --us-info-border: {tokens['info_border']};
    --us-safe-text: {tokens['safe_text']};
    --us-warning-text: {tokens['warning_text']};
    --us-danger-text: {tokens['danger_text']};
    --us-secondary-text: {tokens['secondary_text']};
}}
"""
    external_css = STYLES_PATH.read_text(encoding="utf-8") if STYLES_PATH.exists() else ""
    st.markdown(f"<style>{css_vars}\n{external_css}</style>", unsafe_allow_html=True)


def esc(value: Any) -> str:
    """Safely escape user or dynamic text for HTML insertion."""
    return html.escape(str(value), quote=True)


def render_page_header(title: str, subtitle: str, badge_text: str = "") -> None:
    """Render a consistent header across application pages."""
    badge_html = (
        f'<span class="us-demo-pill"><span class="us-demo-pill-dot"></span>{esc(badge_text)}</span>'
        if badge_text
        else ""
    )
    st.markdown(
        f'<div class="us-page-header">'
        f'<div>'
        f'<h1 class="us-page-title">{esc(title)}</h1>'
        f'<p class="us-page-subtitle">{esc(subtitle)}</p>'
        f'</div>'
        f'{badge_html}'
        f'</div>',
        unsafe_allow_html=True,
    )


def status_badge_html(status: str) -> str:
    """Return a semantic color-coded status badge HTML snippet."""
    normalized = status.strip().lower()
    localized = translate_risk_category(status)
    if normalized in {"low risk", "safe"}:
        return f'<span class="us-badge us-badge-safe">● {esc(localized)}</span>'
    if normalized in {"medium risk", "suspicious"}:
        return f'<span class="us-badge us-badge-warning">▲ {esc(localized)}</span>'
    if normalized in {"high risk", "high-risk", "danger"}:
        return f'<span class="us-badge us-badge-danger">✖ {esc(localized)}</span>'
    return f'<span class="us-badge us-badge-neutral">{esc(status)}</span>'


def score_color(score: int) -> str:
    """Return semantic hex color for a 0-100 risk score (0-29 Low, 30-69 Medium, 70-100 High)."""
    if score <= 29:
        return COLORS["safe"]
    if score <= 69:
        return COLORS["warning"]
    return COLORS["danger"]


def render_scan_table(df: pd.DataFrame, compact: bool = False) -> None:
    """Render a clean, responsive HTML scan table from real database records."""
    if df.empty:
        st.markdown(
            '<div class="us-empty-state">'
            '<div class="us-empty-icon">🛡️</div>'
            '<div class="us-empty-title">No scan records found</div>'
            f'<div class="us-empty-desc">{esc(t("dash_no_scans"))}</div>'
            '</div>',
            unsafe_allow_html=True,
        )
        return

    table_cls = "us-table us-table-compact" if compact else "us-table"
    rows_html: list[str] = []
    for _, row in df.iterrows():
        score = int(row["Risk Score"])
        fill_color = score_color(score)
        type_icon = "🔗" if row["Scan Type"] == "UPI Link" else "📷"
        rows_html.append(
            "<tr>"
            f'<td class="us-mono" style="font-weight:600;white-space:nowrap;">{esc(row["Scan ID"])}</td>'
            f'<td style="white-space:nowrap;">{type_icon} {esc(row["Scan Type"])}</td>'
            f'<td class="us-mono" style="max-width:340px;word-break:break-all;">{esc(row["URL / UPI ID"])}</td>'
            f'<td>{status_badge_html(str(row["Result"]))}</td>'
            '<td>'
            f'<div class="us-score-cell">'
            f'<span style="font-weight:700;color:{fill_color};min-width:26px;">{score}</span>'
            f'<div class="us-score-bar-bg"><div class="us-score-bar-fill" style="width:{score}%;background:{fill_color};"></div></div>'
            '</div>'
            '</td>'
            f'<td style="white-space:nowrap;color:var(--us-text-secondary);">{esc(row["Date"])}</td>'
            "</tr>"
        )

    html_table = (
        '<div class="us-table-wrap">'
        f'<table class="{table_cls}">'
        '<thead><tr>'
        '<th>Scan ID</th>'
        '<th>Scan Type</th>'
        '<th>URL / QR Content</th>'
        '<th>Risk Category</th>'
        '<th>Risk Score</th>'
        '<th>Timestamp</th>'
        '</tr></thead>'
        f'<tbody>{"".join(rows_html)}</tbody>'
        '</table></div>'
    )
    st.markdown(html_table, unsafe_allow_html=True)


def render_threat_intel_cards(ti: dict[str, Any] | None) -> None:
    """Render standardized Threat Intelligence cards across Link & QR scanners."""
    if not ti or not ti.get("queried"):
        reason = (ti or {}).get("reason", "Threat intelligence lookups apply only to HTTP/HTTPS web URLs.")
        st.caption(reason)
        return

    services = ti.get("services") or {}
    cols = st.columns(len(services) if services else 1)
    for col, (name, res) in zip(cols, services.items()):
        status = res.get("status", "unavailable")
        flagged = bool(res.get("flagged", False))
        checked_at = res.get("checked_at", "N/A")
        cached_txt = " (Cached)" if res.get("cached") else ""
        threat_cat = res.get("threat_category", "")
        verdict_label = res.get("verdict_label")

        if status == "ok":
            if flagged:
                label = verdict_label or "Known Threat Detected"
                badge = f'<span class="us-badge us-badge-danger">{esc(label)}</span>'
            else:
                label = verdict_label or "No Known Threat Found"
                badge = f'<span class="us-badge us-badge-safe">{esc(label)}</span>'
        elif status == "not_configured":
            label = verdict_label or "API Configuration Missing"
            badge = f'<span class="us-badge us-badge-neutral">{esc(label)}</span>'
        elif status == "rate_limited":
            label = verdict_label or "Rate Limited"
            badge = f'<span class="us-badge us-badge-warning">{esc(label)}</span>'
        else:
            label = verdict_label or "Check Unavailable"
            badge = f'<span class="us-badge us-badge-warning">{esc(label)}</span>'

        cat_html = (
            f'<div style="font-size:0.78rem;color:var(--us-danger-text);font-weight:600;margin-top:4px;">Category: {esc(threat_cat)}</div>'
            if threat_cat
            else ""
        )

        with col:
            st.markdown(
                '<div class="us-detail-item" style="height:100%;">'
                '<div style="display:flex;justify-content:space-between;align-items:center;gap:6px;margin-bottom:6px;flex-wrap:wrap;">'
                f'<strong style="font-size:0.86rem;">{esc(name)}</strong>{badge}'
                '</div>'
                f'<div style="font-size:0.82rem;color:var(--us-text-secondary);line-height:1.45;">{esc(res.get("details", ""))}</div>'
                f'{cat_html}'
                f'<div style="font-size:0.74rem;color:var(--us-text-muted);margin-top:6px;">Checked: {esc(checked_at)}{esc(cached_txt)}</div>'
                '</div>',
                unsafe_allow_html=True,
            )


def render_security_awareness_box() -> None:
    """Render localized 6-point UPI security awareness tips."""
    tips = get_awareness_tips()
    items_html = "".join(f"<li>🛡️ {esc(tip)}</li>" for tip in tips)
    st.markdown(
        '<div class="us-card" style="border-left:4px solid #14B8A6;">'
        f'<div class="us-card-title">🛡️ {esc(t("awareness_title"))}</div>'
        f'<ul class="us-list">{items_html}</ul>'
        '</div>',
        unsafe_allow_html=True,
    )
