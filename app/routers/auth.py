"""Authentication API endpoints (Guardrails #8 & #9)."""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Response, status

from app.core.security import (
    clear_session_cookie,
    enforce_rate_limit,
    hash_password,
    set_session_cookie,
    verify_password,
)
from app.database import get_db, log_audit, utcnow_iso
from app.schemas import LoginRequest, RegisterRequest

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post(
    "/register",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit("auth_register", max_requests=10, window_seconds=60))],
)
def register_citizen(
    payload: RegisterRequest,
    response: Response,
    db: sqlite3.Connection = Depends(get_db),
):
    existing = db.execute("SELECT id FROM users WHERE email = ?", (payload.email,)).fetchone()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with this email already exists.")

    cur = db.execute(
        "INSERT INTO users (full_name, email, phone, ward_number, pin_code, password_hash, role, is_active, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, 'citizen', 1, ?)",
        (
            payload.full_name.strip(),
            payload.email,
            payload.phone,
            payload.ward_number,
            payload.pin_code,
            hash_password(payload.password),
            utcnow_iso(),
        ),
    )
    user_id = int(cur.lastrowid)
    log_audit(db, user_id, "user_registered", "user", str(user_id), "role=citizen")
    db.commit()

    user = {"id": user_id, "full_name": payload.full_name.strip(), "email": payload.email, "role": "citizen"}
    set_session_cookie(response, user)
    return {"message": "Registration successful.", "user": user}


@router.post(
    "/login",
    dependencies=[Depends(enforce_rate_limit("auth_login", max_requests=10, window_seconds=60))],
)
def login_user(
    payload: LoginRequest,
    response: Response,
    db: sqlite3.Connection = Depends(get_db),
):
    email = payload.email.strip().lower()
    row = db.execute(
        "SELECT id, full_name, email, password_hash, role, is_active FROM users WHERE email = ?",
        (email,),
    ).fetchone()

    if row is None or not row["is_active"] or not verify_password(payload.password, row["password_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password.")

    user = {"id": int(row["id"]), "full_name": row["full_name"], "email": row["email"], "role": row["role"]}
    set_session_cookie(response, user)
    log_audit(db, user["id"], "user_login", "user", str(user["id"]), f"role={user['role']}")
    db.commit()
    return {"message": "Login successful.", "user": user}


@router.post("/logout")
def logout_user(response: Response):
    clear_session_cookie(response)
    return {"message": "Logged out."}
