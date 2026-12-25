"""Dedicated UPI Payment URI parser for UPI Shield."""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from utils.validators import validate_upi_id


def parse_upi_uri(raw_uri: str) -> dict[str, Any]:
    """Parse a `upi://` URI and extract standard UPI parameters safely.

    Extracts:
    - pa (Payee Address)
    - pn (Payee Name)
    - am (Amount)
    - cu (Currency)
    - tn (Transaction Note)
    - tr (Transaction Reference)
    - mc (Merchant Code)
    - url (Embedded External URL)
    """
    cleaned = (raw_uri or "").strip()
    parsed = urlparse(cleaned)
    action = (parsed.netloc or "").lower()
    raw_params = parse_qs(parsed.query, keep_blank_values=True)

    def get_param(key: str) -> str:
        vals = raw_params.get(key, [])
        return unquote(vals[0]).strip() if vals else ""

    params = {
        "pa": get_param("pa"),
        "pn": get_param("pn"),
        "am": get_param("am"),
        "cu": get_param("cu"),
        "tn": get_param("tn"),
        "tr": get_param("tr"),
        "mc": get_param("mc"),
        "url": get_param("url"),
    }

    pa = params["pa"]
    vpa_valid, vpa_msg = validate_upi_id(pa) if pa else (False, "Missing payee address (pa).")

    return {
        "action": action,
        "params": params,
        "vpa_valid": vpa_valid,
        "vpa_message": vpa_msg,
    }
