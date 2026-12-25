"""UPI Shield — AI-Powered UPI Fraud Detection & Protection System.

Full-Stack Application Entry Point:
- Loads environment variables (.env)
- Initializes SQLite database & tables
- Enforces user authentication gate (Login / Signup)
- Routes authenticated users across protected application pages
"""

from __future__ import annotations

from dotenv import load_dotenv
import streamlit as st

from auth.authentication import (
    authenticate_user,
    get_current_user,
    register_user,
    set_authenticated_session,
)
from components.common import (
    APP_DESCRIPTION,
    APP_NAME,
    APP_TAGLINE,
    esc,
    init_session_state,
    inject_styles,
    load_logo_data_uri,
)
from components.dashboard import render_dashboard
from components.fraud_reports import render_fraud_reports
from components.help_support import render_help_support
from components.link_scanner import render_link_scanner
from components.qr_scanner import render_qr_scanner
from components.scan_history import render_scan_history
from components.security_insights import render_security_insights
from components.settings import render_settings
from components.sidebar import render_sidebar
from database.db import init_db


def _toggle_pw(state_key: str) -> None:
    """Toggle boolean password visibility flag in session state."""
    st.session_state[state_key] = not st.session_state.get(state_key, False)


def _password_field_with_toggle(
    label: str,
    input_key: str,
    toggle_state_key: str,
    button_key: str,
    placeholder: str = "",
) -> str:
    """Render a password input with an aligned eye/eye-off visibility toggle button."""
    is_visible = bool(st.session_state.get(toggle_state_key, False))
    inp_col, eye_col = st.columns([6.5, 1])
    with inp_col:
        val = st.text_input(
            label,
            type="default" if is_visible else "password",
            placeholder=placeholder,
            key=input_key,
        )
    with eye_col:
        st.markdown('<div class="us-pw-eye-spacer"></div>', unsafe_allow_html=True)
        st.button(
            "🙈" if is_visible else "👁️",
            key=button_key,
            type="secondary",
            width="stretch",
            help="Hide password" if is_visible else "Show password",
            on_click=_toggle_pw,
            args=(toggle_state_key,),
        )
    return val


def _render_auth_gate() -> None:
    """Render the protected Login / Signup screen when unauthenticated."""
    logo_uri = load_logo_data_uri()
    logo_img = (
        f'<img src="{logo_uri}" alt="UPI Shield Logo" style="width:52px;height:52px;border-radius:14px;" />'
        if logo_uri
        else '<span style="font-size:2rem;">🛡️</span>'
    )

    _, center_col, _ = st.columns([1, 1.55, 1])
    with center_col:
        st.markdown(
            '<div class="us-hero" style="margin-top:0.5rem;padding:24px 26px;">'
            '<div style="display:flex;align-items:center;gap:14px;">'
            f'{logo_img}'
            '<div>'
            f'<h1 class="us-hero-title" style="font-size:1.65rem;">{esc(APP_NAME)}</h1>'
            f'<div style="color:#14B8A6;font-size:0.86rem;font-weight:700;">{esc(APP_TAGLINE)}</div>'
            '</div>'
            '</div>'
            f'<p class="us-hero-subtitle" style="margin-top:10px;font-size:0.90rem;">{esc(APP_DESCRIPTION)}</p>'
            '</div>',
            unsafe_allow_html=True,
        )

        tab_login, tab_signup = st.tabs(["🔐 Login", "📝 Create Account"])

        with tab_login:
            with st.container(border=True):
                st.markdown(
                    '<div class="us-card-title">Sign in to your account</div>'
                    '<div class="us-card-subtitle">Access your private link/QR scanner, scan history, and reports.</div>',
                    unsafe_allow_html=True,
                )
                login_email = st.text_input("Email Address", placeholder="you@example.com", key="login_email")
                login_pw = st.text_input(
                    "Password",
                    type="password",
                    placeholder="Enter your password",
                    key="login_password",
                )
                login_btn = st.button("Sign In", key="login_submit_btn", type="primary", width="stretch")

            if login_btn:
                ok, user_obj, err = authenticate_user(login_email, login_pw)
                if ok and user_obj is not None:
                    set_authenticated_session(user_obj)
                    st.rerun()
                else:
                    st.error(err)

        with tab_signup:
            with st.container(border=True):
                st.markdown(
                    '<div class="us-card-title">Create a UPI Shield account</div>'
                    '<div class="us-card-subtitle">Your password is hashed securely with bcrypt and never stored in plain text.</div>',
                    unsafe_allow_html=True,
                )
                su_name = st.text_input("Full Name", placeholder="e.g., Aarav Sharma", key="signup_name")
                su_email = st.text_input("Email Address", placeholder="you@example.com", key="signup_email")
                su_pw = st.text_input(
                    "Password (min 8 chars, letters + numbers)",
                    type="password",
                    placeholder="Create a strong password",
                    key="signup_password",
                )
                su_confirm = st.text_input(
                    "Confirm Password",
                    type="password",
                    placeholder="Re-enter your password",
                    key="signup_confirm",
                )
                su_btn = st.button("Create Account", key="signup_submit_btn", type="primary", width="stretch")

            if su_btn:
                ok, new_uid, err = register_user(su_name, su_email, su_pw, su_confirm)
                if ok and new_uid is not None:
                    st.success("✅ Account created successfully! You can now sign in on the Login tab.")
                else:
                    st.error(err)


def main() -> None:
    """Initialize environment, DB, theme, auth gate, and route to active page."""
    load_dotenv(override=False)
    init_db()

    st.set_page_config(
        page_title=f"{APP_NAME} — UPI Fraud Protection",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    init_session_state()
    inject_styles()

    user = get_current_user()
    if user is None:
        _render_auth_gate()
        return

    active_page = render_sidebar(user)

    if active_page == "dashboard":
        render_dashboard(user)
    elif active_page == "link_scanner":
        render_link_scanner(user)
    elif active_page == "qr_scanner":
        render_qr_scanner(user)
    elif active_page == "scan_history":
        render_scan_history(user)
    elif active_page == "fraud_reports":
        render_fraud_reports(user)
    elif active_page == "security_insights":
        render_security_insights(user)
    elif active_page == "settings":
        render_settings(user)
    elif active_page == "help_support":
        render_help_support()
    else:
        render_dashboard(user)


if __name__ == "__main__":
    main()
