"""Sidebar navigation component for UPI Shield with collapse/expand toggle & tooltips."""

from __future__ import annotations

import streamlit as st

from auth.authentication import clear_authenticated_session
from components.common import (
    APP_NAME,
    APP_VERSION,
    NAV_PAGES,
    esc,
    load_logo_data_uri,
    navigate_to,
)
from utils.translations import t


def _toggle_sidebar() -> None:
    """Toggle collapsed/expanded sidebar state."""
    st.session_state["sidebar_collapsed"] = not st.session_state.get("sidebar_collapsed", False)


def render_sidebar(user: dict) -> str:
    """Render collapsible branded sidebar navigation, user badge, and logout button."""
    collapsed = bool(st.session_state.get("sidebar_collapsed", False))
    logo_uri = load_logo_data_uri()
    logo_html = (
        f'<img src="{logo_uri}" alt="UPI Shield Logo" style="width:38px;height:38px;border-radius:10px;" />'
        if logo_uri
        else '<span style="font-size:1.35rem;">🛡️</span>'
    )

    if collapsed:
        st.markdown(
            """
            <style>
            section[data-testid="stSidebar"] {
                width: 78px !important;
                min-width: 78px !important;
                max-width: 78px !important;
                transition: width 0.22s ease, min-width 0.22s ease !important;
            }
            section[data-testid="stSidebar"] > div:first-child {
                padding-left: 0.45rem !important;
                padding-right: 0.45rem !important;
            }
            section[data-testid="stSidebar"] .stButton > button {
                justify-content: center !important;
                padding: 0.55rem 0.2rem !important;
                text-align: center !important;
            }
            section[data-testid="stSidebar"] .stButton > button p {
                text-align: center !important;
                font-size: 1.15rem !important;
            }
            </style>
            """,
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            """
            <style>
            section[data-testid="stSidebar"] {
                transition: width 0.22s ease, min-width 0.22s ease !important;
            }
            </style>
            """,
            unsafe_allow_html=True,
        )

    with st.sidebar:
        # Collapse / Expand Control Row
        if collapsed:
            st.button(
                "☰",
                key="sidebar_toggle_btn",
                type="secondary",
                width="stretch",
                help="Expand sidebar",
                on_click=_toggle_sidebar,
            )
            st.markdown(
                f'<div style="display:flex;justify-content:center;padding:6px 0 10px 0;" title="{esc(APP_NAME)}">'
                f'<div class="us-sidebar-logo">{logo_html}</div>'
                '</div>',
                unsafe_allow_html=True,
            )
        else:
            brand_col, toggle_col = st.columns([4.2, 1])
            with brand_col:
                st.markdown(
                    '<div class="us-sidebar-brand" style="margin-bottom:0;border-bottom:none;padding-bottom:4px;">'
                    f'<div class="us-sidebar-logo">{logo_html}</div>'
                    '<div>'
                    f'<div class="us-sidebar-title">🛡️ {esc(APP_NAME)}</div>'
                    f'<div class="us-sidebar-tag">{esc(t("tagline"))}</div>'
                    '</div>'
                    '</div>',
                    unsafe_allow_html=True,
                )
            with toggle_col:
                st.markdown("<div style='height: 6px;'></div>", unsafe_allow_html=True)
                st.button(
                    "◀",
                    key="sidebar_toggle_btn",
                    type="secondary",
                    width="stretch",
                    help="Collapse sidebar",
                    on_click=_toggle_sidebar,
                )

            st.markdown(
                '<div style="border-bottom:1px solid rgba(255,255,255,0.10);margin:6px 0 10px 0;"></div>',
                unsafe_allow_html=True,
            )

            # User profile strip (expanded only)
            st.markdown(
                '<div class="us-sidebar-user">'
                f'<div class="us-sidebar-user-name">👤 {esc(user.get("full_name", "User"))}</div>'
                f'<div class="us-sidebar-user-email">{esc(user.get("email", ""))}</div>'
                '</div>',
                unsafe_allow_html=True,
            )

        active_page = st.session_state.get("active_page", "dashboard")
        current_group = None

        for page in NAV_PAGES:
            if not collapsed and page["group"] != current_group:
                current_group = page["group"]
                st.markdown(
                    f'<div class="us-nav-group-label">{esc(current_group)}</div>',
                    unsafe_allow_html=True,
                )

            is_active = active_page == page["id"]
            label = t(page["label_key"])
            btn_text = page["icon"] if collapsed else f"{page['icon']}  {label}"
            st.button(
                btn_text,
                key=f"nav_btn_{page['id']}",
                type="primary" if is_active else "secondary",
                width="stretch",
                help=label,
                on_click=navigate_to,
                args=(page["id"],),
            )

        st.markdown("<div style='height: 10px;'></div>", unsafe_allow_html=True)
        logout_label = t("btn_logout")
        st.button(
            "🚪" if collapsed else f"🚪  {logout_label}",
            key="sidebar_logout_btn",
            type="secondary",
            width="stretch",
            help=logout_label,
            on_click=clear_authenticated_session,
        )

        if not collapsed:
            active_theme = st.session_state.get("theme", "Light")
            st.markdown(
                '<div class="us-sidebar-footer">'
                '<div class="us-sidebar-footer-title">'
                '<span class="us-sidebar-footer-dot"></span>Active Protection'
                '</div>'
                '<div class="us-sidebar-footer-text">'
                f'v{esc(APP_VERSION)} · Theme: {esc(active_theme)}'
                '</div>'
                '</div>',
                unsafe_allow_html=True,
            )

    return st.session_state.get("active_page", "dashboard")
