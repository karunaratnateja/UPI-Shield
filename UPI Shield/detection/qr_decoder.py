"""Dedicated QR code decoding module using OpenCV (and optional pyzbar fallback)."""

from __future__ import annotations

import cv2
import numpy as np
from PIL import Image


def _extract_multi(detector: cv2.QRCodeDetector, img: np.ndarray) -> list[str]:
    """Extract all unique non-empty QR payloads from an image array."""
    found: list[str] = []

    try:
        ok, decoded_info, _, _ = detector.detectAndDecodeMulti(img)
        if ok and decoded_info:
            for item in decoded_info:
                cleaned = (item or "").strip()
                if cleaned and cleaned not in found:
                    found.append(cleaned)
    except cv2.error:
        pass

    if not found:
        try:
            single, _, _ = detector.detectAndDecode(img)
            if single and single.strip():
                found.append(single.strip())
        except cv2.error:
            pass

    return found


def decode_qr_codes_from_pil(pil_image: Image.Image) -> tuple[bool, list[str], str]:
    """Decode one or more QR codes from a PIL Image safely.

    Uses OpenCV QRCodeDetector across RGB, grayscale, and upscaled Otsu thresholded
    variants to improve resilience on blurry or small screenshots, with optional pyzbar fallback.

    Returns:
        (success, list_of_decoded_strings, error_message)
    """
    rgb = pil_image.convert("RGB")
    img_np = np.array(rgb)
    bgr = cv2.cvtColor(img_np, cv2.COLOR_RGB2BGR)
    detector = cv2.QRCodeDetector()

    # Attempt 1: direct BGR
    payloads = _extract_multi(detector, bgr)
    if payloads:
        return True, payloads, ""

    # Attempt 2: grayscale
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    payloads = _extract_multi(detector, gray)
    if payloads:
        return True, payloads, ""

    # Attempt 3: upscaled + Otsu threshold for small/blurry QR images
    upscaled = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
    _, thresh = cv2.threshold(upscaled, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    payloads = _extract_multi(detector, thresh)
    if payloads:
        return True, payloads, ""

    # Optional pyzbar fallback if installed
    try:
        from pyzbar.pyzbar import decode as pyzbar_decode  # type: ignore

        decoded = pyzbar_decode(rgb)
        pyz_payloads: list[str] = []
        for sym in decoded:
            if sym.data:
                txt = sym.data.decode("utf-8", errors="replace").strip()
                if txt and txt not in pyz_payloads:
                    pyz_payloads.append(txt)
        if pyz_payloads:
            return True, pyz_payloads, ""
    except Exception:
        pass

    return (
        False,
        [],
        "No readable QR code was detected in the uploaded image. The image may be blurry, damaged, or contain no QR code.",
    )
