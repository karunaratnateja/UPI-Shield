"""Dashboard page component powered by real user-specific SQLite statistics."""

from __future__ import annotations

import plotly.graph_objects as go
import streamlit as st

from components.common import (
    COLORS,
    esc,
    get_theme_tokens,
    navigate_to,
    render_scan_table,
    render_security_awareness_box,
)
from database.models import (
    get_user_daily_trend_df,
    get_user_dashboard_stats,
    get_user_scans_df,
)
from utils.translations import t


def _render_kpi_card(
    label: str,
    value: int,
    subtitle: str,
    icon: str,
    accent: str,
    icon_bg: str,
) -> None:
    st.markdown(
        f'<div class="us-kpi-card" style="--kpi-accent:{accent};--kpi-icon-bg:{icon_bg};">'
        '<div class="us-kpi-top">'
        f'<span class="us-kpi-label">{esc(label)}</span>'
        f'<span class="us-kpi-icon">{icon}</span>'
        '</div>'
        f'<div class="us-kpi-value">{value:,}</div>'
        '<div class="us-kpi-footer">'
        f'<span class="us-kpi-delta">{esc(subtitle)}</span>'
        '<span>Live DB</span>'
        '</div>'
        '</div>',
        unsafe_allow_html=True,
    )


def _build_daily_trend_chart(user_id: int) -> go.Figure:
    tokens = get_theme_tokens()
    df = get_user_daily_trend_df(user_id, days=7)

    fig = go.Figure()
    fig.add_trace(
        go.Bar(
            name="Low Risk",
            x=df["Day"],
            y=df["Low Risk"],
            marker_color=COLORS["safe"],
            marker_line_width=0,
        )
    )
    fig.add_trace(
        go.Bar(
            name="Medium Risk",
            x=df["Day"],
            y=df["Medium Risk"],
            marker_color=COLORS["warning"],
            marker_line_width=0,
        )
    )
    fig.add_trace(
        go.Bar(
            name="High Risk",
            x=df["Day"],
            y=df["High Risk"],
            marker_color=COLORS["danger"],
            marker_line_width=0,
        )
    )

    fig.update_layout(
        barmode="stack",
        height=300,
        margin=dict(l=8, r=8, t=12, b=8),
        paper_bgcolor=tokens["plotly_bg"],
        plot_bgcolor=tokens["plotly_bg"],
        font=dict(color=tokens["plotly_font"], family="Inter, sans-serif", size=12),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1,
            font=dict(color=tokens["plotly_font"]),
        ),
        xaxis=dict(
            showgrid=False,
            linecolor=tokens["plotly_grid"],
            tickfont=dict(color=tokens["plotly_font"]),
        ),
        yaxis=dict(
            title=dict(text="Scans", font=dict(color=tokens["text_muted"])),
            gridcolor=tokens["plotly_grid"],
            zerolinecolor=tokens["plotly_grid"],
            tickfont=dict(color=tokens["plotly_font"]),
            dtick=1,
        ),
        bargap=0.35,
        hovermode="x unified",
    )
    return fig


def _build_risk_donut(stats: dict[str, int]) -> go.Figure:
    tokens = get_theme_tokens()
    total = stats["total_scans"]
    labels = ["Low Risk", "Medium Risk", "High Risk"]
    values = [stats["low_risk_scans"], stats["medium_risk_scans"], stats["high_risk_scans"]]

    fig = go.Figure(
        data=[
            go.Pie(
                labels=labels,
                values=values if total > 0 else [1],
                hole=0.64,
                marker=dict(
                    colors=[COLORS["safe"], COLORS["warning"], COLORS["danger"]]
                    if total > 0
                    else [tokens["border"]]
                ),
                textinfo="percent" if total > 0 else "none",
                textfont=dict(size=12, color="#FFFFFF"),
                hovertemplate=(
                    "<b>%{label}</b><br>Scans: %{value:,}<br>Share: %{percent}<extra></extra>"
                    if total > 0
                    else "No scans yet<extra></extra>"
                ),
                sort=False,
            )
        ]
    )
    fig.update_layout(
        height=300,
        margin=dict(l=8, r=8, t=12, b=8),
        paper_bgcolor=tokens["plotly_bg"],
        plot_bgcolor=tokens["plotly_bg"],
        font=dict(color=tokens["plotly_font"], family="Inter, sans-serif", size=12),
        showlegend=total > 0,
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=-0.06,
            xanchor="center",
            x=0.5,
            font=dict(color=tokens["plotly_font"]),
        ),
        annotations=[
            dict(
                text=f"<b>{total:,}</b><br><span style='font-size:11px'>Total Scans</span>",
                x=0.5,
                y=0.5,
                font=dict(size=18, color=tokens["plotly_font"]),
                showarrow=False,
            )
        ],
    )
    return fig


def _build_scan_type_chart(stats: dict[str, int]) -> go.Figure:
    tokens = get_theme_tokens()
    fig = go.Figure(
        data=[
            go.Bar(
                x=["UPI Link", "QR Code"],
                y=[stats["link_scans"], stats["qr_scans"]],
                marker_color=[COLORS["secondary"], COLORS["accent"]],
                text=[stats["link_scans"], stats["qr_scans"]],
                textposition="auto",
                textfont=dict(color="#FFFFFF", size=13),
            )
        ]
    )
    fig.update_layout(
        height=250,
        margin=dict(l=12, r=12, t=12, b=34),
        paper_bgcolor=tokens["plotly_bg"],
        plot_bgcolor=tokens["plotly_bg"],
        font=dict(color=tokens["plotly_font"], family="Inter, sans-serif", size=12),
        xaxis=dict(type="category", showgrid=False, automargin=True, tickfont=dict(color=tokens["plotly_font"], size=12)),
        yaxis=dict(gridcolor=tokens["plotly_grid"], tickfont=dict(color=tokens["plotly_font"]), dtick=1),
        bargap=0.45,
    )
    return fig


def render_dashboard(user: dict) -> None:
    """Render the real-time Dashboard using SQLite statistics scoped to `user['id']`."""
    user_id = int(user["id"])
    stats = get_user_dashboard_stats(user_id)

    # Hero Header
    st.markdown(
        '<div class="us-hero">'
        '<div>'
        '<div class="us-hero-kicker">🛡️ UPI Security Command Center</div>'
        f'<h1 class="us-hero-title">{esc(t("dash_welcome"))}</h1>'
        f'<p class="us-hero-subtitle">{esc(t("dash_subtitle"))}</p>'
        '</div>'
        '<div class="us-hero-meta">'
        f'<span class="us-hero-tag">{esc(t("tagline"))}</span>'
        f'<span class="us-hero-mode">Signed in as {esc(user.get("full_name", "User"))}</span>'
        '</div>'
        '</div>',
        unsafe_allow_html=True,
    )

    # 5 Real KPI Summary Cards (zeros when no scans exist)
    total = stats["total_scans"]
    low_pct = f"{(stats['low_risk_scans'] / total * 100):.0f}%" if total else "0%"
    med_pct = f"{(stats['medium_risk_scans'] / total * 100):.0f}%" if total else "0%"
    high_pct = f"{(stats['high_risk_scans'] / total * 100):.0f}%" if total else "0%"

    k1, k2, k3, k4, k5 = st.columns(5)
    with k1:
        _render_kpi_card(
            t("dash_total_scans"),
            stats["total_scans"],
            "All saved scans",
            "🛡️",
            COLORS["secondary"],
            "rgba(37, 99, 235, 0.12)",
        )
    with k2:
        _render_kpi_card(
            t("dash_low_risk"),
            stats["low_risk_scans"],
            f"{low_pct} of scans",
            "✅",
            COLORS["safe"],
            "rgba(22, 163, 74, 0.12)",
        )
    with k3:
        _render_kpi_card(
            t("dash_medium_risk"),
            stats["medium_risk_scans"],
            f"{med_pct} of scans",
            "⚠️",
            COLORS["warning"],
            "rgba(245, 158, 11, 0.14)",
        )
    with k4:
        _render_kpi_card(
            t("dash_high_risk"),
            stats["high_risk_scans"],
            f"{high_pct} of scans",
            "🚨",
            COLORS["danger"],
            "rgba(220, 38, 38, 0.12)",
        )
    with k5:
        _render_kpi_card(
            t("dash_reported_items"),
            stats["total_reports"],
            "Submitted reports",
            "🚩",
            COLORS["accent"],
            "rgba(20, 184, 166, 0.14)",
        )

    st.markdown("<div style='height: 6px;'></div>", unsafe_allow_html=True)

    # Quick Actions
    st.markdown(f"### {t('dash_quick_actions')}")
    qa1, qa2, qa3 = st.columns(3)
    with qa1:
        st.markdown(
            '<div class="us-action-card">'
            '<div class="us-action-head">'
            '<div class="us-action-icon" style="background:rgba(37,99,235,0.12);">🔗</div>'
            f'<div class="us-action-title">{esc(t("nav_link_scanner"))}</div>'
            '</div>'
            '<p class="us-action-desc">Inspect payment URLs for phishing, lookalike domains, shorteners &amp; threat intel.</p>'
            '</div>',
            unsafe_allow_html=True,
        )
        st.button(
            f"🔗 {t('btn_scan_link')}",
            key="dash_quick_link",
            type="primary",
            width="stretch",
            on_click=navigate_to,
            args=("link_scanner",),
        )

    with qa2:
        st.markdown(
            '<div class="us-action-card">'
            '<div class="us-action-head">'
            '<div class="us-action-icon" style="background:rgba(20,184,166,0.14);">📷</div>'
            f'<div class="us-action-title">{esc(t("nav_qr_scanner"))}</div>'
            '</div>'
            '<p class="us-action-desc">Decode QR code images, extract UPI parameters (pa, pn, am, tn), and detect scams.</p>'
            '</div>',
            unsafe_allow_html=True,
        )
        st.button(
            f"📷 {t('btn_scan_qr')}",
            key="dash_quick_qr",
            type="primary",
            width="stretch",
            on_click=navigate_to,
            args=("qr_scanner",),
        )

    with qa3:
        st.markdown(
            '<div class="us-action-card">'
            '<div class="us-action-head">'
            '<div class="us-action-icon" style="background:rgba(220,38,38,0.11);">🚩</div>'
            f'<div class="us-action-title">{esc(t("nav_fraud_reports"))}</div>'
            '</div>'
            '<p class="us-action-desc">Submit suspicious UPI IDs, URLs, and evidence screenshots to your report log.</p>'
            '</div>',
            unsafe_allow_html=True,
        )
        st.button(
            f"🚩 {t('nav_fraud_reports')}",
            key="dash_quick_report",
            type="secondary",
            width="stretch",
            on_click=navigate_to,
            args=("fraud_reports",),
        )

    st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)

    # Charts Row
    st.markdown(f"### {t('dash_overview')}")
    if stats["total_scans"] == 0:
        st.info("No scan analytics yet — your database has 0 scans. Run a UPI Link or QR Code scan to populate real-time charts.")
    else:
        c1, c2 = st.columns([1.6, 1])
        with c1:
            with st.container(border=True):
                st.markdown(
                    '<div class="us-card-title">📈 7-Day Scan Activity</div>'
                    '<div class="us-card-subtitle">Daily scans grouped by risk category</div>',
                    unsafe_allow_html=True,
                )
                st.plotly_chart(_build_daily_trend_chart(user_id), width="stretch", config={"displayModeBar": False})

        with c2:
            with st.container(border=True):
                st.markdown(
                    '<div class="us-card-title">🎯 Risk Distribution</div>'
                    '<div class="us-card-subtitle">Low, Medium &amp; High Risk breakdown</div>',
                    unsafe_allow_html=True,
                )
                st.plotly_chart(_build_risk_donut(stats), width="stretch", config={"displayModeBar": False})

        with st.container(border=True):
            st.markdown(
                f'<div class="us-card-title">🔀 Scan Type Distribution ({stats["link_scans"]} UPI Links · {stats["qr_scans"]} QR Codes)</div>'
                '<div class="us-card-subtitle">Comparison of UPI Link scans vs QR Code scans</div>',
                unsafe_allow_html=True,
            )
            st.plotly_chart(_build_scan_type_chart(stats), width="stretch", config={"displayModeBar": False})

    st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)

    # Recent Detection History
    hdr_col, btn_col = st.columns([3, 1])
    with hdr_col:
        st.markdown(f"### {t('dash_recent_activity')}")
    with btn_col:
        st.button(
            f"{t('nav_scan_history')} →",
            key="dash_view_history",
            type="secondary",
            width="stretch",
            on_click=navigate_to,
            args=("scan_history",),
        )

    scans_df = get_user_scans_df(user_id).head(6)
    compact_mode = st.session_state.get("pref_compact_tables", False)
    render_scan_table(scans_df, compact=compact_mode)

    st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)
    render_security_awareness_box()
