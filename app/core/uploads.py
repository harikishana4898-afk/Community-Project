"""Secure image upload verification and sanitization (Security Guardrail #12)."""

from __future__ import annotations

import io
import uuid
from typing import Optional

from fastapi import HTTPException, UploadFile, status
from PIL import Image, UnidentifiedImageError

from app.config import settings

MAGIC_SIGNATURES = (
    (b"\xff\xd8\xff", "JPEG"),
    (b"\x89PNG\r\n\x1a\n", "PNG"),
    (b"RIFF", "WEBP"),
)


def _detect_magic_format(data: bytes) -> Optional[str]:
    for prefix, fmt in MAGIC_SIGNATURES:
        if data.startswith(prefix):
            if fmt == "WEBP" and data[8:12] != b"WEBP":
                continue
            return fmt
    return None


async def save_verified_image(upload: Optional[UploadFile]) -> Optional[str]:
    if upload is None or not upload.filename:
        return None

    raw = await upload.read(settings.MAX_UPLOAD_BYTES + 1)
    if not raw:
        return None

    if len(raw) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Image exceeds maximum allowed size of {settings.MAX_UPLOAD_MB} MB.",
        )

    detected_fmt = _detect_magic_format(raw)
    if detected_fmt is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unsupported file type. Only valid JPEG, PNG, or WEBP images are allowed.",
        )

    try:
        probe = Image.open(io.BytesIO(raw))
        probe.verify()
    except (UnidentifiedImageError, OSError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is not a valid image.",
        )

    try:
        clean_img = Image.open(io.BytesIO(raw))
        clean_img.thumbnail((1600, 1600))
        if detected_fmt == "PNG":
            out_ext = "png"
            out_fmt = "PNG"
            if clean_img.mode not in ("RGB", "RGBA"):
                clean_img = clean_img.convert("RGBA")
        else:
            out_ext = "jpg"
            out_fmt = "JPEG"
            if clean_img.mode != "RGB":
                clean_img = clean_img.convert("RGB")

        filename = f"{uuid.uuid4().hex}.{out_ext}"
        dest = settings.UPLOAD_DIR / filename
        clean_img.save(dest, format=out_fmt, quality=85, optimize=True)
        return filename
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to process uploaded image safely.",
        )
