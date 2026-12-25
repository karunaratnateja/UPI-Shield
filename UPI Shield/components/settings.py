"""Settings page component for UPI Shield (Language, Theme, Profile, Password, Logout)."""

from __future__ import annotations

import os

import streamlit as st

from auth.authentication import (
    change_user_password,
    clear_authenticated_session,
    persist_user_pref,
)
from components.common import (
    APP_DESCRIPTION,
    APP_NAME,
    APP_STAGE,
    APP_VERSION,
    esc,
    render_page_header,
)
from ml.predict import get_model_status
from utils.translations import LANGUAGE_OPTIONS, t


def _reset_preferences() -> None:
    st.session_state["theme"] = "Light"
    st.session_state["settings_theme_radio"] = "Light"
    st.session_state["language"] = "en"
    st.session_state["settings_lang_select"] = "en"
    st.session_state["pref_high_risk_alerts"] = True
    st.session_state["pref_compact_tables"] = False
    st.session_state["pref_show_tips"] = True
    persist_user_pref(language="en", theme="Light")


def render_settings(user: dict) -> None:
    """Render Settings page with language, theme, user profile, password change, and logout."""
    render_page_header(
        t("settings_title"),
        t("settings_subtitle"),
        badge_text="Account & Preferences",
    )

    left_col, right_col = st.columns([1.25, 1])

    with left_col:
        # Language & Theme Preferences
        with st.container(border=True):
            st.markdown(
                '<div class="us-card-title">🌐 Language &amp; Appearance</div>'
                '<div class="us-card-subtitle">Switch UI language (English, Telugu, Hindi) and Light/Dark theme.</div>',
                unsafe_allow_html=True,
            )

            lang_codes = list(LANGUAGE_OPTIONS.keys())
            current_lang = st.session_state.get("language", "en")
            if current_lang not in lang_codes:
                current_lang = "en"

            selected_lang = st.selectbox(
                "Application Language",
                options=lang_codes,
                index=lang_codes.index(current_lang),
                format_func=lambda code: LANGUAGE_OPTIONS[code],
                key="settings_lang_select",
            )
            if selected_lang != current_lang:
                st.session_state["language"] = selected_lang
                persist_user_pref(language=selected_lang)
                st.rerun()

            current_theme = st.session_state.get("theme", "Light")
            if "settings_theme_radio" not in st.session_state:
                st.session_state["settings_theme_radio"] = current_theme
            selected_theme = st.radio(
                "Color Theme",
                options=["Light", "Dark"],
                horizontal=True,
                key="settings_theme_radio",
            )
            if selected_theme != current_theme:
                st.session_state["theme"] = selected_theme
                persist_user_pref(theme=selected_theme)
                st.rerun()

            st.toggle("High-risk alert banners", key="pref_high_risk_alerts")
            st.toggle("Compact table rows", key="pref_compact_tables")
            st.toggle("Show inline scanner safety tips", key="pref_show_tips")

            b1, b2 = st.columns(2)
            with b1:
                if st.button(f"💾 {t('btn_save_prefs')}", key="settings_save_btn", type="primary", width="stretch"):
                    persist_user_pref(language=st.session_state["language"], theme=st.session_state["theme"])
                    st.success("Preferences saved to your profile.")
            with b2:
                st.button(
                    f"↩️ {t('btn_reset')}",
                    key="settings_reset_btn",
                    type="secondary",
                    width="stretch",
                    on_click=_reset_preferences,
                )

        # Change Password
        with st.container(border=True):
            st.markdown(
                '<div class="us-card-title">🔐 Change Password</div>'
                '<div class="us-card-subtitle">Passwords are stored securely using salted bcrypt hashes.</div>',
                unsafe_allow_html=True,
            )
            with st.form("change_password_form", clear_on_submit=True):
                curr_pw = st.text_input("Current Password", type="password", key="cp_current")
                new_pw = st.text_input("New Password (min 8 chars, letters + numbers)", type="password", key="cp_new")
                conf_pw = st.text_input("Confirm New Password", type="password", key="cp_confirm")
                cp_submit = st.form_submit_button("Update Password", type="primary", width="stretch")

            if cp_submit:
                ok, msg = change_user_password(int(user["id"]), curr_pw, new_pw, conf_pw)
                if ok:
                    st.success(msg)
                else:
                    st.error(msg)

    with right_col:
        # User Profile Card
        with st.container(border=True):
            st.markdown(
                '<div class="us-card-title">👤 User Profile</div>'
                '<div class="us-card-subtitle">Your authenticated UPI Shield account details.</div>',
                unsafe_allow_html=True,
            )
            st.markdown(
                '<div class="us-detail-grid" style="grid-template-columns:1fr;">'
                f'<div class="us-detail-item"><div class="us-detail-label">Full Name</div><div class="us-detail-val">{esc(user.get("full_name", ""))}</div></div>'
                f'<div class="us-detail-item"><div class="us-detail-label">Email Address</div><div class="us-detail-val us-mono">{esc(user.get("email", ""))}</div></div>'
                f'<div class="us-detail-item"><div class="us-detail-label">Member Since</div><div class="us-detail-val">{esc(user.get("created_at", ""))}</div></div>'
                '</div>',
                unsafe_allow_html=True,
            )
            st.button(
                f"🚪 {t('btn_logout')}",
                key="settings_logout_btn",
                type="secondary",
                width="stretch",
                on_click=clear_authenticated_session,
            )

        # System & Integration Status
        ml_status = get_model_status()
        gsb_ok = bool(os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "").strip())
        vt_ok = bool(os.getenv("VIRUSTOTAL_API_KEY", "").strip())
        uh_ok = bool(os.getenv("URLHAUS_AUTH_KEY", "").strip())

        with st.container(border=True):
            st.markdown(
                '<div class="us-card-title">🛡️ Application &amp; Engine Status</div>'
                '<div class="us-card-subtitle">Live status of security engines and API integrations.</div>',
                unsafe_allow_html=True,
            )
            st.markdown(
                '<div class="us-detail-grid" style="grid-template-columns:1fr;">'
                f'<div class="us-detail-item"><div class="us-detail-label">Application</div><div class="us-detail-val">{esc(APP_NAME)} v{esc(APP_VERSION)} ({esc(APP_STAGE)})</div></div>'
                f'<div class="us-detail-item"><div class="us-detail-label">Description</div><div style="font-size:0.85rem;color:var(--us-text-secondary);">{esc(APP_DESCRIPTION)}</div></div>'
                f'<div class="us-detail-item"><div class="us-detail-label">ML Classifier Status</div><div class="us-detail-val">{esc(ml_status["status"])}</div></div>'
                '<div class="us-detail-item"><div class="us-detail-label">Threat Intelligence Keys</div>'
                f'<div style="font-size:0.84rem;color:var(--us-text-secondary);">'
                f'Google Safe Browsing: <strong>{"Configured" if gsb_ok else "Not Configured"}</strong><br/>'
                f'VirusTotal: <strong>{"Configured" if vt_ok else "Not Configured"}</strong><br/>'
                f'URLhaus: <strong>{"Configured" if uh_ok else "Not Configured"}</strong>'
                '</div></div>'
                '</div>',
                unsafe_allow_html=True,
            )
