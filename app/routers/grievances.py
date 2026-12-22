"""Citizen grievance APIs (Guardrails #2 IDOR, #5 Bounds, #7 Atomic Upvote, #9 Rate Limit, #12 Uploads)."""

from __future__ import annotations

import sqlite3
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status

from app.core.security import enforce_rate_limit, get_optional_user, require_authenticated_user
from app.core.uploads import save_verified_image
from app.database import (
    CATEGORY_TO_DEPARTMENT,
    compute_sla_due_iso,
    generate_ticket_code,
    get_db,
    is_grievance_overdue,
    log_audit,
    utcnow_iso,
)
from app.schemas import CommentCreateRequest, GrievanceCreateRequest
from app.services.ai_service import triage_grievance_text

router = APIRouter(prefix="/api/grievances", tags=["grievances"])


def _can_view_grievance(grievance: dict[str, Any], user: Optional[dict[str, Any]]) -> bool:
    if bool(grievance["is_public"]):
        return True
    if user is None:
        return False
    if user["role"] in {"officer", "admin"}:
        return True
    return int(grievance["citizen_id"]) == int(user["id"])


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_rate_limit("grievance_create", max_requests=15, window_seconds=60))],
)
async def create_grievance(
    title: str = Form(...),
    description: str = Form(...),
    category: str = Form(...),
    ward: str = Form(...),
    pin_code: str = Form(...),
    landmark: Optional[str] = Form(default=None),
    priority: int = Form(default=3),
    is_public: bool = Form(default=True),
    photo: Optional[UploadFile] = File(default=None),
    user: dict[str, Any] = Depends(require_authenticated_user),
    db: sqlite3.Connection = Depends(get_db),
):
    validated = GrievanceCreateRequest(
        title=title,
        description=description,
        category=category,
        ward=ward,
        pin_code=pin_code,
        landmark=landmark,
        priority=priority,
        is_public=is_public,
    )

    saved_photo = await save_verified_image(photo)
    ticket_code = generate_ticket_code(db)
    department = CATEGORY_TO_DEPARTMENT[validated.category]
    triage = triage_grievance_text(validated.title, validated.description, validated.category)
    now = utcnow_iso()

    cur = db.execute(
        "INSERT INTO grievances "
        "(ticket_code, citizen_id, title, description, category, department, ward, pin_code, landmark, "
        "status, priority, is_public, upvote_count, before_image_path, ai_summary, sla_due_at, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'submitted', ?, ?, 0, ?, ?, ?, ?, ?)",
        (
            ticket_code,
            int(user["id"]),
            validated.title.strip(),
            validated.description.strip(),
            validated.category,
            department,
            validated.ward.strip(),
            validated.pin_code,
            validated.landmark.strip() if validated.landmark else None,
            validated.priority,
            1 if validated.is_public else 0,
            saved_photo,
            triage.short_summary,
            compute_sla_due_iso(validated.category),
            now,
            now,
        ),
    )
    grievance_id = int(cur.lastrowid)
    log_audit(db, int(user["id"]), "grievance_created", "grievance", ticket_code, f"category={validated.category}")
    db.commit()

    return {
        "id": grievance_id,
        "ticket_code": ticket_code,
        "department": department,
        "status": "submitted",
        "before_image_path": saved_photo,
        "ai_summary": triage.short_summary,
    }


@router.get("")
def list_grievances(
    scope: str = Query(default="public", pattern="^(public|mine)$"),
    limit: int = Query(default=25, ge=1, le=100),
    user: Optional[dict[str, Any]] = Depends(get_optional_user),
    db: sqlite3.Connection = Depends(get_db),
):
    if scope == "mine":
        if user is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Login required.")
        rows = db.execute(
            "SELECT * FROM grievances WHERE citizen_id = ? ORDER BY created_at DESC LIMIT ?",
            (int(user["id"]), limit),
        ).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM grievances WHERE is_public = 1 ORDER BY upvote_count DESC, created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()

    items = []
    for r in rows:
        item = dict(r)
        item["is_overdue"] = is_grievance_overdue(item)
        items.append(item)
    return {"items": items}


@router.get("/{ticket_code}")
def get_grievance(
    ticket_code: str,
    user: Optional[dict[str, Any]] = Depends(get_optional_user),
    db: sqlite3.Connection = Depends(get_db),
):
    row = db.execute("SELECT * FROM grievances WHERE ticket_code = ?", (ticket_code.strip().upper(),)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found.")

    item = dict(row)
    if not _can_view_grievance(item, user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="You do not have access to this private ticket.")

    comments = [
        dict(c)
        for c in db.execute(
            "SELECT c.id, c.body, c.created_at, u.full_name AS author_name, u.role AS author_role "
            "FROM grievance_comments c JOIN users u ON u.id = c.author_id "
            "WHERE c.grievance_id = ? ORDER BY c.created_at ASC",
            (int(item["id"]),),
        ).fetchall()
    ]
    item["is_overdue"] = is_grievance_overdue(item)
    item["comments"] = comments
    return item


@router.post("/{ticket_code}/upvote")
def upvote_grievance(
    ticket_code: str,
    user: dict[str, Any] = Depends(require_authenticated_user),
    db: sqlite3.Connection = Depends(get_db),
):
    row = db.execute("SELECT * FROM grievances WHERE ticket_code = ?", (ticket_code.strip().upper(),)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found.")
    item = dict(row)
    if not _can_view_grievance(item, user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    try:
        db.execute(
            "INSERT INTO grievance_upvotes (user_id, grievance_id, created_at) VALUES (?, ?, ?)",
            (int(user["id"]), int(item["id"]), utcnow_iso()),
        )
        db.execute(
            "UPDATE grievances SET upvote_count = upvote_count + 1, updated_at = ? WHERE id = ?",
            (utcnow_iso(), int(item["id"])),
        )
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="You have already upvoted this grievance.")

    updated = db.execute("SELECT upvote_count FROM grievances WHERE id = ?", (int(item["id"]),)).fetchone()
    return {"ticket_code": item["ticket_code"], "upvote_count": int(updated["upvote_count"])}


@router.post("/{ticket_code}/comments", status_code=status.HTTP_201_CREATED)
def add_comment(
    ticket_code: str,
    payload: CommentCreateRequest,
    user: dict[str, Any] = Depends(require_authenticated_user),
    db: sqlite3.Connection = Depends(get_db),
):
    row = db.execute("SELECT * FROM grievances WHERE ticket_code = ?", (ticket_code.strip().upper(),)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found.")
    item = dict(row)
    if not _can_view_grievance(item, user):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    db.execute(
        "INSERT INTO grievance_comments (grievance_id, author_id, body, created_at) VALUES (?, ?, ?, ?)",
        (int(item["id"]), int(user["id"]), payload.body.strip(), utcnow_iso()),
    )
    db.commit()
    return {"message": "Comment added."}


@router.post("/{ticket_code}/reopen")
def reopen_grievance(
    ticket_code: str,
    user: dict[str, Any] = Depends(require_authenticated_user),
    db: sqlite3.Connection = Depends(get_db),
):
    row = db.execute("SELECT * FROM grievances WHERE ticket_code = ?", (ticket_code.strip().upper(),)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found.")
    item = dict(row)
    if int(item["citizen_id"]) != int(user["id"]):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only the original citizen can reopen this ticket.")
    if item["status"] != "resolved":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only resolved tickets can be reopened.")

    db.execute(
        "UPDATE grievances SET status = 'reopened', resolved_at = NULL, updated_at = ? WHERE id = ?",
        (utcnow_iso(), int(item["id"])),
    )
    log_audit(db, int(user["id"]), "grievance_reopened", "grievance", item["ticket_code"], "citizen reopened")
    db.commit()
    return {"ticket_code": item["ticket_code"], "status": "reopened"}
