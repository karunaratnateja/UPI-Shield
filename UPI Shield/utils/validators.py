"""Input validation and safe upload handling utilities for UPI Shield."""

from __future__ import annotations

import io
import re
import uuid
from pathlib import Path
from urllib.parse import urlparse

from PIL import Image, UnidentifiedImageError

EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
UPI_ID_REGEX = re.compile(r"^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z][a-zA-Z0-9.\-]{1,64}$")

ALLOWED_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}
ALLOWED_PIL_FORMATS = {"PNG", "JPEG", "WEBP"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024  # 5 MB

ALLOWED_SCHEMES = {"http", "https", "upi"}


def validate_email(email: str) -> tuple[bool, str]:
    """Validate email format and return (is_valid, normalized_or_error)."""
    cleaned = (email or "").strip().lower()
    if not cleaned:
        return False, "Email address is required."
    if len(cleaned) > 254 or not EMAIL_REGEX.match(cleaned):
        return False, "Please enter a valid email address."
    return True, cleaned


def validate_password(password: str) -> tuple[bool, str]:
    """Validate password complexity requirements."""
    if not password:
        return False, "Password is required."
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must be 128 characters or fewer."
    if not re.search(r"[A-Za-z]", password):
        return False, "Password must contain at least one letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one number."
    return True, ""


def validate_full_name(name: str) -> tuple[bool, str]:
    """Validate user's display name."""
    cleaned = (name or "").strip()
    if len(cleaned) < 2:
        return False, "Full name must be at least 2 characters."
    if len(cleaned) > 80:
        return False, "Full name must be 80 characters or fewer."
    return True, cleaned


def validate_upi_id(upi_id: str) -> tuple[bool, str]:
    """Validate basic UPI VPA syntax (user@handle)."""
    cleaned = (upi_id or "").strip()
    if not cleaned:
        return False, "UPI ID is empty."
    if not UPI_ID_REGEX.match(cleaned):
        return False, "UPI ID format looks invalid (expected format: name@bankhandle)."
    return True, cleaned


def normalize_and_validate_url(raw_url: str) -> tuple[bool, str, str]:
    """Safely validate & normalize a URL/UPI link WITHOUT opening or fetching it.

    Returns:
        (is_valid, normalized_url_or_empty, error_message)
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return False, "", "Please enter a URL or UPI payment link to scan."
    if len(cleaned) > 2048:
        return False, "", "URL is too long (maximum 2048 characters)."
    if any(ch.isspace() for ch in cleaned):
        return False, "", "URL cannot contain spaces or line breaks."
    if any(ord(ch) < 32 for ch in cleaned):
        return False, "", "URL contains invalid control characters."

    candidate = cleaned
    if "://" not in candidate:
        # Handle bare upi: without // or normal domains
        if candidate.lower().startswith("upi:"):
            return False, "", "Malformed UPI URI. Expected format like `upi://pay?pa=name@bank&pn=Name`."
        candidate = "http://" + candidate

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return False, "", "Unable to parse URL structure."

    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, "", f"Unsupported URL scheme `{scheme}`. Only http, https, and upi links are supported."

    if scheme == "upi":
        if (parsed.netloc or "").lower() not in {"pay", "collect", "mandate"}:
            return False, "", "Unrecognized UPI action. Expected `upi://pay?...`."
        return True, candidate, ""

    hostname = (parsed.hostname or "").strip()
    if not hostname:
        return False, "", "URL is missing a valid domain name or host."

    return True, candidate, ""


def validate_uploaded_image(raw_bytes: bytes, filename: str) -> tuple[bool, Image.Image | None, str]:
    """Validate uploaded image bytes safely via size, extension, and PIL decoding."""
    if not raw_bytes:
        return False, None, "Uploaded file is empty."
    if len(raw_bytes) > MAX_IMAGE_BYTES:
        return False, None, f"Image exceeds maximum size of {MAX_IMAGE_BYTES // (1024 * 1024)} MB."

    ext = Path(filename or "").suffix.lower()
    if ext not in ALLOWED_IMAGE_EXTENSIONS:
        return False, None, "Unsupported file type. Please upload a PNG, JPG, JPEG, or WEBP image."

    try:
        img = Image.open(io.BytesIO(raw_bytes))
        img.load()
        fmt = (img.format or "").upper()
        if fmt not in ALLOWED_PIL_FORMATS:
            return False, None, f"Image content format `{fmt or 'unknown'}` is not allowed."
        return True, img, ""
    except (UnidentifiedImageError, OSError, ValueError):
        return False, None, "The uploaded file is corrupted or not a valid image."


def save_evidence_image(raw_bytes: bytes, filename: str, evidence_dir: Path) -> tuple[bool, str, str]:
    """Validate and safely store supporting evidence using a random UUID filename.

    Returns:
        (success, relative_stored_name_or_empty, error_message)
    """
    ok, img, err = validate_uploaded_image(raw_bytes, filename)
    if not ok or img is None:
        return False, "", err

    evidence_dir.mkdir(parents=True, exist_ok=True)
    fmt = (img.format or "PNG").upper()
    ext_map = {"PNG": ".png", "JPEG": ".jpg", "WEBP": ".webp"}
    safe_name = f"{uuid.uuid4().hex}{ext_map.get(fmt, '.png')}"
    target_path = (evidence_dir / safe_name).resolve()

    # Path traversal guard
    if evidence_dir.resolve() not in target_path.parents:
        return False, "", "Invalid storage path rejected."

    try:
        # Re-encode image cleanly via PIL to strip suspicious trailing bytes/metadata
        save_fmt = "JPEG" if fmt == "JPEG" else fmt
        if save_fmt == "JPEG" and img.mode in ("RGBA", "P", "LA"):
            img = img.convert("RGB")
        img.save(target_path, format=save_fmt)
        return True, safe_name, ""
    except OSError:
        return False, "", "Failed to store evidence image safely."
