"""Application configuration (Security Guardrail #3: backend-only secrets)."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


class Settings:
    APP_ENV: str = os.getenv("APP_ENV", "development").lower()
    APP_NAME: str = os.getenv("APP_NAME", "NagarMitra - Public Grievance Portal")
    DEBUG: bool = os.getenv("DEBUG", "true").lower() == "true"

    # Security Guardrail #3: Secret keys live strictly on the backend.
    SESSION_SECRET_KEY: str = os.getenv("SESSION_SECRET_KEY") or secrets.token_hex(32)
    SESSION_COOKIE_NAME: str = "nagarmitra_session"
    SESSION_COOKIE_SECURE: bool = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
    SESSION_MAX_AGE_SECONDS: int = int(os.getenv("SESSION_MAX_AGE_SECONDS", str(60 * 60 * 12)))

    DATABASE_PATH: Path = Path(os.getenv("DATABASE_PATH", str(BASE_DIR / "nagarmitra.db")))

    # Backend-only Gemini API credentials
    GEMINI_API_KEY: str = os.getenv("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip()

    # Upload constraints (Security Guardrail #5 & #12)
    UPLOAD_DIR: Path = BASE_DIR / "uploads"
    MAX_UPLOAD_MB: int = int(os.getenv("MAX_UPLOAD_MB", "5"))
    MAX_UPLOAD_BYTES: int = MAX_UPLOAD_MB * 1024 * 1024

    # Security Guardrail #6: Webhook HMAC secret
    WEBHOOK_HMAC_SECRET: str = os.getenv("WEBHOOK_HMAC_SECRET", "dev-webhook-secret")


settings = Settings()
settings.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
