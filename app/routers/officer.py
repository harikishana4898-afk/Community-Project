"""Officer/Admin API endpoints (Security Guardrail #1: Server-side RBAC)."""

from __future__ import annotations

import sqlite3
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status

from app.core.security import require_officer
from app.core.uploads import save_verified_image
from app.database import get_db, is_grievance_overdue, log_audit, utcnow_iso
from app.schemas import OfficerUpdateRequest

router = APIRouter(prefix="/api/officer", tags=["officer"])


@router.get("/grievances")
def officer_queue(
    status_filter: Optional[str] = Query(default=None),
    category_filter: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    officer: dict[str, Any] = Depends(require_officer),
    db: sqlite3.Connection = Depends(get_db),
):
    clauses = ["1=1"]
    params: list[Any] = []
    if status_filter:
        clauses.append("status = ?")
        params.append(status_filter)
    if category_filter:
        clauses.append("category = ?")
        params.append(category_filter)
    params.append(limit)

    query = (
        f"SELECT * FROM grievances WHERE {' AND '.join(clauses)} "
        "ORDER BY priority DESC, upvote_count DESC, created_at ASC LIMIT ?"
    )
    rows = db.execute(query, tuple(params)).fetchall()
    items = []
    for r in rows:
        item = dict(r)
        item["is_overdue"] = is_grievance_overdue(item)
        items.append(item)
    return {"officer": officer["full_name"], "items": items}


@router.post("/grievances/{ticket_code}/update")
async def officer_update_grievance(
    ticket_code: str,
    status_value: str = Form(..., alias="status"),
    priority: Optional[int] = Form(default=None),
    officer_remarks: Optional[str] = Form(default=None),
    after_photo: Optional[UploadFile] = File(default=None),
    officer: dict[str, Any] = Depends(require_officer),
    db: sqlite3.Connection = Depends(get_db),
):
    validated = OfficerUpdateRequest(status=status_value, priority=priority, officer_remarks=officer_remarks)
    row = db.execute("SELECT * FROM grievances WHERE ticket_code = ?", (ticket_code.strip().upper(),)).fetchone()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found.")

    saved_after_photo = await save_verified_image(after_photo)
    resolved_at = utcnow_iso() if validated.status in {"resolved", "closed"} else row["resolved_at"]

    db.execute(
        "UPDATE grievances SET status = ?, priority = ?, officer_remarks = ?, assigned_officer_id = ?, "
        "after_image_path = COALESCE(?, after_image_path), resolved_at = ?, updated_at = ? WHERE id = ?",
        (
            validated.status,
            validated.priority if validated.priority is not None else int(row["priority"]),
            validated.officer_remarks.strip() if validated.officer_remarks else row["officer_remarks"],
            int(officer["id"]),
            saved_after_photo,
            resolved_at,
            utcnow_iso(),
            int(row["id"]),
        ),
    )
    log_audit(
        db,
        int(officer["id"]),
        "officer_status_update",
        "grievance",
        row["ticket_code"],
        f"status={validated.status}",
    )
    db.commit()
    return {"ticket_code": row["ticket_code"], "status": validated.status, "after_image_path": saved_after_photo}


@router.get("/analytics")
def officer_analytics(
    officer: dict[str, Any] = Depends(require_officer),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = [dict(r) for r in db.execute("SELECT status, category, sla_due_at FROM grievances").fetchall()]
    total = len(rows)
    resolved = sum(1 for r in rows if r["status"] in {"resolved", "closed"})
    overdue = sum(1 for r in rows if is_grievance_overdue(r))
    by_category: dict[str, int] = {}
    for r in rows:
        by_category[r["category"]] = by_category.get(r["category"], 0) + 1
    return {
        "total": total,
        "resolved": resolved,
        "open": total - resolved,
        "overdue": overdue,
        "resolution_rate_pct": round((resolved / total) * 100, 1) if total else 0.0,
        "by_category": by_category,
    }
