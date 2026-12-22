"""SQLite database initialization and parameterized query helpers (Guardrail #14)."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Generator

from app.config import settings

CIVIC_CATEGORIES = [
    "Roads & Potholes",
    "Garbage & Sanitation",
    "Water Supply",
    "Streetlights",
    "Drainage & Sewerage",
    "Electricity",
    "Public Safety & Parks",
    "Other",
]

CATEGORY_TO_DEPARTMENT = {
    "Roads & Potholes": "Public Works Department (PWD)",
    "Garbage & Sanitation": "Solid Waste & Sanitation Dept",
    "Water Supply": "Municipal Water Board",
    "Streetlights": "Municipal Electrical Wing",
    "Drainage & Sewerage": "Stormwater & Sewerage Dept",
    "Electricity": "State Electricity Distribution (DISCOM)",
    "Public Safety & Parks": "Civic Amenities & Parks Dept",
    "Other": "General Municipal Cell",
}

CATEGORY_SLA_DAYS = {
    "Water Supply": 2,
    "Electricity": 2,
    "Drainage & Sewerage": 3,
    "Garbage & Sanitation": 3,
    "Streetlights": 4,
    "Roads & Potholes": 7,
    "Public Safety & Parks": 5,
    "Other": 7,
}

VALID_STATUSES = [
    "submitted",
    "assigned",
    "in_progress",
    "resolved",
    "closed",
    "reopened",
    "rejected",
]


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def utcnow_iso() -> str:
    return utcnow().isoformat()


def compute_sla_due_iso(category: str) -> str:
    days = CATEGORY_SLA_DAYS.get(category, 7)
    return (utcnow() + timedelta(days=days)).isoformat()


def is_grievance_overdue(row: dict[str, Any]) -> bool:
    if row["status"] in {"resolved", "closed", "rejected"}:
        return False
    due = datetime.fromisoformat(row["sla_due_at"])
    if due.tzinfo is None:
        due = due.replace(tzinfo=timezone.utc)
    return utcnow() > due


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(settings.DATABASE_PATH), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def get_db() -> Generator[sqlite3.Connection, None, None]:
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()


def init_db() -> None:
    conn = get_connection()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                phone TEXT,
                ward_number TEXT,
                pin_code TEXT,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'citizen',
                department TEXT,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS grievances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ticket_code TEXT NOT NULL UNIQUE,
                citizen_id INTEGER NOT NULL,
                assigned_officer_id INTEGER,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                category TEXT NOT NULL,
                department TEXT NOT NULL,
                ward TEXT NOT NULL,
                pin_code TEXT NOT NULL,
                landmark TEXT,
                status TEXT NOT NULL DEFAULT 'submitted',
                priority INTEGER NOT NULL DEFAULT 3,
                is_public INTEGER NOT NULL DEFAULT 1,
                upvote_count INTEGER NOT NULL DEFAULT 0,
                before_image_path TEXT,
                after_image_path TEXT,
                officer_remarks TEXT,
                ai_summary TEXT,
                sla_due_at TEXT NOT NULL,
                resolved_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (citizen_id) REFERENCES users(id),
                FOREIGN KEY (assigned_officer_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS grievance_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                grievance_id INTEGER NOT NULL,
                author_id INTEGER NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (grievance_id) REFERENCES grievances(id) ON DELETE CASCADE,
                FOREIGN KEY (author_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS grievance_upvotes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                grievance_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE(user_id, grievance_id),
                FOREIGN KEY (user_id) REFERENCES users(id),
                FOREIGN KEY (grievance_id) REFERENCES grievances(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id INTEGER,
                action TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def generate_ticket_code(conn: sqlite3.Connection) -> str:
    year = utcnow().year
    row = conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM grievances").fetchone()
    next_num = int(row["max_id"]) + 1
    return f"NM-{year}-{next_num:04d}"


def log_audit(
    conn: sqlite3.Connection,
    actor_id: int | None,
    action: str,
    target_type: str,
    target_id: str,
    details: str = "",
) -> None:
    conn.execute(
        "INSERT INTO audit_logs (actor_id, action, target_type, target_id, details, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (actor_id, action, target_type, target_id, details, utcnow_iso()),
    )
