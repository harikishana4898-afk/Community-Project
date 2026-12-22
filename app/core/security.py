"""Authentication, RBAC, signed HttpOnly cookies, HMAC verification, and rate limiting.

Enforces Security Guardrails:
  #1 Server-side administrative/officer role verification
  #3 Backend-only secret signing keys
  #6 Constant-time HMAC-SHA256 webhook verification helper
  #8 Server-side role enforcement
  #9 Per-IP sliding-window rate limiting
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from typing import Any, Optional

from fastapi import Depends, HTTPException, Request, Response, status
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.config import settings
from app.database import get_db

try:
    from argon2 import PasswordHasher
    from argon2.exceptions import InvalidHashError, VerifyMismatchError

    _argon2_hasher: Optional[PasswordHasher] = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)
except ImportError:
    _argon2_hasher = None
    InvalidHashError = ValueError  # type: ignore[assignment]
    VerifyMismatchError = ValueError  # type: ignore[assignment]

session_serializer = URLSafeTimedSerializer(settings.SESSION_SECRET_KEY, salt="nagarmitra-session-v1")


def hash_password(plain_password: str) -> str:
    if _argon2_hasher is not None:
        return _argon2_hasher.hash(plain_password)
    salt = secrets.token_hex(16)
    dk = hashlib.scrypt(plain_password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1)
    return f"scrypt${salt}${dk.hex()}"


def verify_password(plain_password: str, hashed_password: str) -> bool:
    if hashed_password.startswith("scrypt$"):
        try:
            _, salt, stored_hex = hashed_password.split("$", 2)
            dk = hashlib.scrypt(plain_password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1)
            return hmac.compare_digest(dk.hex(), stored_hex)
        except ValueError:
            return False
    if _argon2_hasher is not None:
        try:
            return _argon2_hasher.verify(hashed_password, plain_password)
        except (VerifyMismatchError, InvalidHashError):
            return False
    return False


def create_session_token(user: dict[str, Any]) -> str:
    return session_serializer.dumps({"uid": int(user["id"]), "role": str(user["role"])})


def set_session_cookie(response: Response, user: dict[str, Any]) -> None:
    token = create_session_token(user)
    response.set_cookie(
        key=settings.SESSION_COOKIE_NAME,
        value=token,
        max_age=settings.SESSION_MAX_AGE_SECONDS,
        httponly=True,
        secure=settings.SESSION_COOKIE_SECURE,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=settings.SESSION_COOKIE_NAME, path="/")


def get_optional_user(request: Request, db: sqlite3.Connection = Depends(get_db)) -> Optional[dict[str, Any]]:
    token = request.cookies.get(settings.SESSION_COOKIE_NAME)
    if not token:
        return None
    try:
        payload = session_serializer.loads(token, max_age=settings.SESSION_MAX_AGE_SECONDS)
    except (BadSignature, SignatureExpired):
        return None

    user_id = payload.get("uid")
    if not isinstance(user_id, int):
        return None

    row = db.execute(
        "SELECT id, full_name, email, phone, ward_number, pin_code, role, department, is_active "
        "FROM users WHERE id = ? AND is_active = 1",
        (user_id,),
    ).fetchone()
    return dict(row) if row else None


def require_authenticated_user(user: Optional[dict[str, Any]] = Depends(get_optional_user)) -> dict[str, Any]:
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Please log in.",
        )
    return user


def require_officer(user: dict[str, Any] = Depends(require_authenticated_user)) -> dict[str, Any]:
    if user["role"] not in {"officer", "admin"}:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Officer or administrator privileges required.",
        )
    return user


def verify_webhook_hmac(raw_body: bytes, provided_signature: str, secret: Optional[str] = None) -> bool:
    if not provided_signature:
        return False
    key = (secret if secret is not None else settings.WEBHOOK_HMAC_SECRET).encode("utf-8")
    expected = hmac.new(key, raw_body, hashlib.sha256).hexdigest()
    normalized = provided_signature.removeprefix("sha256=").strip().lower()
    return hmac.compare_digest(expected, normalized)


class SlidingWindowRateLimiter:
    def __init__(self) -> None:
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def reset(self) -> None:
        self._buckets.clear()

    def check(self, key: str, max_requests: int, window_seconds: int) -> None:
        now = time.monotonic()
        bucket = self._buckets[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= max_requests:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded. Please wait a moment before trying again.",
            )
        bucket.append(now)


rate_limiter = SlidingWindowRateLimiter()


def enforce_rate_limit(scope: str, max_requests: int, window_seconds: int = 60):
    def _dependency(request: Request) -> None:
        client_ip = request.client.host if request.client else "unknown"
        rate_limiter.check(f"{scope}:{client_ip}", max_requests=max_requests, window_seconds=window_seconds)

    return _dependency
