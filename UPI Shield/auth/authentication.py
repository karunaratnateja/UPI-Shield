"""User authentication, signup, password change, and session helpers."""

from __future__ import annotations

from typing import Any

import streamlit as st

from auth.password_utils import hash_password, verify_password
from database.models import (
    create_user,
    get_user_by_email,
    get_user_by_id,
    get_user_with_hash_by_id,
    update_user_password,
    update_user_preferences,
)
from utils.validators import validate_email, validate_full_name, validate_password


def register_user(full_name: str, email: str, password: str, confirm_password: str) -> tuple[bool, int | None, str]:
    """Validate and register a new user account with salted bcrypt hashing."""
    ok_name, name_or_err = validate_full_name(full_name)
    if not ok_name:
        return False, None, name_or_err

    ok_email, email_or_err = validate_email(email)
    if not ok_email:
        return False, None, email_or_err

    ok_pw, pw_err = validate_password(password)
    if not ok_pw:
        return False, None, pw_err

    if password != confirm_password:
        return False, None, "Password and confirm password do not match."

    if get_user_by_email(email_or_err) is not None:
        return False, None, "An account with this email address already exists."

    pw_hash = hash_password(password)
    return create_user(name_or_err, email_or_err, pw_hash)


def authenticate_user(email: str, password: str) -> tuple[bool, dict[str, Any] | None, str]:
    """Authenticate a user by email and password."""
    ok_email, email_or_err = validate_email(email)
    if not ok_email:
        return False, None, "Please enter a valid email address."
    if not password:
        return False, None, "Please enter your password."

    user_row = get_user_by_email(email_or_err)
    if not user_row or not verify_password(password, user_row["password_hash"]):
        return False, None, "Invalid email or password."

    safe_user = {
        "id": int(user_row["id"]),
        "full_name": user_row["full_name"],
        "email": user_row["email"],
        "preferred_language": user_row.get("preferred_language", "en"),
        "preferred_theme": user_row.get("preferred_theme", "Light"),
        "created_at": user_row["created_at"],
    }
    return True, safe_user, ""


def change_user_password(
    user_id: int,
    current_password: str,
    new_password: str,
    confirm_password: str,
) -> tuple[bool, str]:
    """Change a logged-in user's password after verifying their current password."""
    user_row = get_user_with_hash_by_id(user_id)
    if not user_row:
        return False, "User account not found."

    if not verify_password(current_password, user_row["password_hash"]):
        return False, "Current password is incorrect."

    ok_pw, pw_err = validate_password(new_password)
    if not ok_pw:
        return False, pw_err

    if new_password != confirm_password:
        return False, "New password and confirmation do not match."

    if verify_password(new_password, user_row["password_hash"]):
        return False, "New password must be different from your current password."

    new_hash = hash_password(new_password)
    if update_user_password(user_id, new_hash):
        return True, "Password updated successfully."
    return False, "Could not update password. Please try again."


def set_authenticated_session(user: dict[str, Any]) -> None:
    """Populate Streamlit session state for an authenticated user."""
    st.session_state["auth_user"] = user
    st.session_state["is_authenticated"] = True
    st.session_state["language"] = user.get("preferred_language", "en")
    st.session_state["theme"] = user.get("preferred_theme", "Light")
    st.session_state["settings_theme_radio"] = st.session_state["theme"]
    st.session_state["active_page"] = "dashboard"
    # Reset per-user transient scanner state
    st.session_state["link_scan_result"] = None
    st.session_state["qr_scan_result"] = None
    st.session_state["link_url_input"] = ""


def clear_authenticated_session() -> None:
    """Log out cleanly and clear all user-specific session state."""
    keys_to_clear = [
        "auth_user",
        "is_authenticated",
        "link_scan_result",
        "qr_scan_result",
        "qr_last_file_sig",
        "link_url_input",
        "hist_search",
        "hist_selected_scan_id",
        "report_success_msg",
    ]
    for key in keys_to_clear:
        st.session_state.pop(key, None)
    st.session_state["active_page"] = "dashboard"
    st.session_state["is_authenticated"] = False
    st.session_state["qr_uploader_version"] = st.session_state.get("qr_uploader_version", 0) + 1


def get_current_user() -> dict[str, Any] | None:
    """Return the currently authenticated user profile (refreshed safely)."""
    if not st.session_state.get("is_authenticated", False):
        return None
    cached = st.session_state.get("auth_user")
    if not cached or "id" not in cached:
        return None
    fresh = get_user_by_id(int(cached["id"]))
    if fresh:
        st.session_state["auth_user"] = fresh
        return fresh
    clear_authenticated_session()
    return None


def persist_user_pref(language: str | None = None, theme: str | None = None) -> None:
    """Persist language or theme change for the active user if logged in."""
    user = st.session_state.get("auth_user")
    if user and "id" in user:
        update_user_preferences(int(user["id"]), preferred_language=language, preferred_theme=theme)
