"""CLI seed script for creating Officer/Admin accounts and sample Indian civic data.

Run with:
    python -m app.core.seed
"""

from __future__ import annotations

import os
from datetime import timedelta

from app.core.security import hash_password
from app.database import (
    CATEGORY_TO_DEPARTMENT,
    get_connection,
    init_db,
    utcnow,
    utcnow_iso,
)


def seed_database() -> None:
    init_db()
    conn = get_connection()
    try:
        officer_email = os.getenv("SEED_OFFICER_EMAIL", "officer@nagarmitra.gov.in").strip().lower()
        officer_password = os.getenv("SEED_OFFICER_PASSWORD", "Officer@1234")

        officer = conn.execute("SELECT id FROM users WHERE email = ?", (officer_email,)).fetchone()
        if officer is None:
            cur = conn.execute(
                "INSERT INTO users (full_name, email, phone, ward_number, pin_code, password_hash, role, department, is_active, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)",
                (
                    "Rajesh Kulkarni (Municipal Officer)",
                    officer_email,
                    "9845011223",
                    "Ward 14 - Indiranagar",
                    "560038",
                    hash_password(officer_password),
                    "officer",
                    "Public Works Department (PWD)",
                    utcnow_iso(),
                ),
            )
            officer_id = int(cur.lastrowid)
        else:
            officer_id = int(officer["id"])

        citizen_email = "aarav.sharma@example.in"
        citizen = conn.execute("SELECT id FROM users WHERE email = ?", (citizen_email,)).fetchone()
        if citizen is None:
            cur = conn.execute(
                "INSERT INTO users (full_name, email, phone, ward_number, pin_code, password_hash, role, department, is_active, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'citizen', NULL, 1, ?)",
                (
                    "Aarav Sharma",
                    citizen_email,
                    "9880123456",
                    "Ward 14 - Indiranagar",
                    "560038",
                    hash_password("Citizen@1234"),
                    utcnow_iso(),
                ),
            )
            citizen_id = int(cur.lastrowid)
        else:
            citizen_id = int(citizen["id"])

        existing_count = conn.execute("SELECT COUNT(*) AS cnt FROM grievances").fetchone()["cnt"]
        if existing_count == 0:
            now = utcnow()
            samples = [
                (
                    "NM-2026-0001",
                    citizen_id,
                    officer_id,
                    "Deep pothole near 100 Feet Road bus stop",
                    "Large waterlogged pothole causing two-wheeler skids near the CMH Road junction bus stop.",
                    "Roads & Potholes",
                    CATEGORY_TO_DEPARTMENT["Roads & Potholes"],
                    "Ward 14 - Indiranagar",
                    "560038",
                    "Near Indiranagar Metro Pillar 42",
                    "in_progress",
                    4,
                    1,
                    14,
                    "PWD road repair crew scheduled with cold-mix asphalt.",
                    (now + timedelta(days=3)).isoformat(),
                    None,
                ),
                (
                    "NM-2026-0002",
                    citizen_id,
                    None,
                    "Streetlights not working on 4th Cross residential lane",
                    "Six consecutive LED streetlights have been completely off for 4 nights, creating a safety hazard.",
                    "Streetlights",
                    CATEGORY_TO_DEPARTMENT["Streetlights"],
                    "Ward 19 - Yelahanka New Town",
                    "560064",
                    "Opposite Sector A Park",
                    "submitted",
                    4,
                    1,
                    9,
                    None,
                    (now - timedelta(days=1)).isoformat(),
                    None,
                ),
                (
                    "NM-2026-0003",
                    citizen_id,
                    officer_id,
                    "Garbage collection van skipped lane for 3 days",
                    "Segregated waste bins are overflowing at the corner of 2nd Main because the morning tipper did not arrive.",
                    "Garbage & Sanitation",
                    CATEGORY_TO_DEPARTMENT["Garbage & Sanitation"],
                    "Ward 14 - Indiranagar",
                    "560038",
                    "Behind BDA Complex",
                    "resolved",
                    3,
                    1,
                    6,
                    "Sanitation squad cleared the waste and restored daily 7:30 AM pickup.",
                    (now + timedelta(days=1)).isoformat(),
                    (now - timedelta(hours=5)).isoformat(),
                ),
            ]
            for s in samples:
                conn.execute(
                    "INSERT INTO grievances "
                    "(ticket_code, citizen_id, assigned_officer_id, title, description, category, department, "
                    "ward, pin_code, landmark, status, priority, is_public, upvote_count, officer_remarks, "
                    "sla_due_at, resolved_at, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (*s, utcnow_iso(), utcnow_iso()),
                )

        conn.commit()
        print("Seed completed successfully.")
        print(f"  Officer login: {officer_email} / {officer_password}")
        print(f"  Demo Citizen:  {citizen_email} / Citizen@1234")
    finally:
        conn.close()


if __name__ == "__main__":
    seed_database()
