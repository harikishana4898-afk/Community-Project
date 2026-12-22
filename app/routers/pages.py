"""Server-rendered Jinja2 HTML routes (Guardrails #1, #2, #11)."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.core.security import (
    clear_session_cookie,
    get_optional_user,
    hash_password,
    set_session_cookie,
    verify_password,
)
from app.core.uploads import save_verified_image
from app.database import (
    CATEGORY_TO_DEPARTMENT,
    CIVIC_CATEGORIES,
    VALID_STATUSES,
    compute_sla_due_iso,
    generate_ticket_code,
    get_db,
    is_grievance_overdue,
    log_audit,
    utcnow_iso,
)
from app.schemas import GrievanceCreateRequest, RegisterRequest
from app.services.ai_service import triage_grievance_text

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(tags=["pages"])


def _ctx(request: Request, user: Optional[dict[str, Any]], **extra: Any) -> dict[str, Any]:
    return {"request": request, "user": user, **extra}


@router.get("/", response_class=HTMLResponse)
def home_page(
    request: Request,
    ticket: Optional[str] = None,
    user: Optional[dict[str, Any]] = Depends(get_optional_user),
    db: sqlite3.Connection = Depends(get_db),
):
    rows = [dict(r) for r in db.execute("SELECT status, sla_due_at FROM grievances").fetchall()]
    total = len(rows)
    resolved = sum(1 for r in rows if r["status"] in {"resolved", "closed"})
    overdue = sum(1 for r in rows if is_grievance_overdue(r))

    tracked = None
    track_error = None
    if ticket:
        found = db.execute("SELECT * FROM grievances WHERE ticket_code = ?", (ticket.strip().upper(),)).fetchone()
        if found is None:
            track_error = f"No grievance found with Ticket ID '{ticket.strip().upper()}'."
        else:
            item = dict(found)
            if not item["is_public"] and (
                user is None or (user["role"] not in {"officer", "admin"} and int(item["citizen_id"]) != int(user["id"]))
            ):
                track_error = "This ticket is marked private. Please log in as the owner or an officer to view it."
            else:
                item["is_overdue"] = is_grievance_overdue(item)
                tracked = item

    recent_public = []
    for r in db.execute("SELECT * FROM grievances WHERE is_public = 1 ORDER BY upvote_count DESC, created_at DESC LIMIT 6").fetchall():
        d = dict(r)
        d["is_overdue"] = is_grievance_overdue(d)
        recent_public.append(d)

    return templates.TemplateResponse(
        request,
        "index.html",
        _ctx(
            request,
            user,
            stats={"total": total, "resolved": resolved, "open": total - resolved, "overdue": overdue},
            tracked=tracked,
            track_error=track_error,
            recent_public=recent_public,
        ),
    )


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request, user: Optional[dict[str, Any]] = Depends(get_optional_user)):
    if user:
        return RedirectResponse(url="/officer/dashboard" if user["role"] in {"officer", "admin"} else "/citizen/dashboard", status_code=303)
    return templates.TemplateResponse(request, "auth/login.html", _ctx(request, None, error=None))


@router.post("/login")
def login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: sqlite3.Connection = Depends(get_db),
):
    row = db.execute(
        "SELECT id, full_name, email, password_hash, role, is_active FROM users WHERE email = ?",
        (email.strip().lower(),),
    ).fetchone()
    if row is None or not row["is_active"] or not verify_password(password, row["password_hash"]):
        return templates.TemplateResponse(
            request, "auth/login.html", _ctx(request, None, error="Invalid email or password."), status_code=401
        )
    user = dict(row)
    dest = "/officer/dashboard" if user["role"] in {"officer", "admin"} else "/citizen/dashboard"
    resp = RedirectResponse(url=dest, status_code=303)
    set_session_cookie(resp, user)
    return resp


@router.get("/staff/login", response_class=HTMLResponse)
def staff_login_page(request: Request, user: Optional[dict[str, Any]] = Depends(get_optional_user)):
    if user and user["role"] in {"officer", "admin"}:
        return RedirectResponse(url="/officer/dashboard", status_code=303)
    return templates.TemplateResponse(request, "auth/staff_login.html", _ctx(request, user, error=None))


@router.post("/staff/login")
def staff_login_submit(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: sqlite3.Connection = Depends(get_db),
):
    row = db.execute(
        "SELECT id, full_name, email, password_hash, role, is_active FROM users WHERE email = ?",
        (email.strip().lower(),),
    ).fetchone()
    if row is None or not row["is_active"] or row["role"] not in {"officer", "admin"} or not verify_password(password, row["password_hash"]):
        return templates.TemplateResponse(
            request,
            "auth/staff_login.html",
            _ctx(request, None, error="Invalid municipal officer credentials."),
            status_code=401,
        )
    resp = RedirectResponse(url="/officer/dashboard", status_code=303)
    set_session_cookie(resp, dict(row))
    return resp


@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request, user: Optional[dict[str, Any]] = Depends(get_optional_user)):
    if user:
        return RedirectResponse(url="/citizen/dashboard", status_code=303)
    return templates.TemplateResponse(request, "auth/register.html", _ctx(request, None, error=None))


@router.post("/register")
def register_submit(
    request: Request,
    full_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    phone: Optional[str] = Form(default=None),
    ward_number: Optional[str] = Form(default=None),
    pin_code: Optional[str] = Form(default=None),
    db: sqlite3.Connection = Depends(get_db),
):
    try:
        validated = RegisterRequest(
            full_name=full_name,
            email=email,
            password=password,
            phone=phone or None,
            ward_number=ward_number or None,
            pin_code=pin_code or None,
        )
    except Exception as exc:
        return templates.TemplateResponse(
            request, "auth/register.html", _ctx(request, None, error=str(exc)), status_code=400
        )

    if db.execute("SELECT id FROM users WHERE email = ?", (validated.email,)).fetchone():
        return templates.TemplateResponse(
            request, "auth/register.html", _ctx(request, None, error="Email is already registered."), status_code=409
        )

    cur = db.execute(
        "INSERT INTO users (full_name, email, phone, ward_number, pin_code, password_hash, role, is_active, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, 'citizen', 1, ?)",
        (
            validated.full_name.strip(),
            validated.email,
            validated.phone,
            validated.ward_number,
            validated.pin_code,
            hash_password(validated.password),
            utcnow_iso(),
        ),
    )
    user_id = int(cur.lastrowid)
    db.commit()
    resp = RedirectResponse(url="/citizen/dashboard", status_code=303)
    set_session_cookie(resp, {"id": user_id, "role": "citizen"})
    return resp


@router.post("/logout")
def logout_submit():
    resp = RedirectResponse(url="/", status_code=303)
    clear_session_cookie(resp)
    return resp


@router.get("/citizen/dashboard", response_class=HTMLResponse)
def citizen_dashboard(
    request: Request,
    user: Optional[dict[str, Any]] = Depends(get_optional_user),
    db: sqlite3.Connection = Depends(get_db),
):
    if user is None:
        return RedirectResponse(url="/login", status_code=303)
    my_grievances = []
    for r in db.execute("SELECT * FROM grievances WHERE citizen_id = ? ORDER BY created_at DESC", (int(user["id"]),)).fetchall():
        d = dict(r)
        d["is_overdue"] = is_grievance_overdue(d)
        my_grievances.append(d)

    ward_issues = []
    for r in db.execute("SELECT * FROM grievances WHERE is_public = 1 ORDER BY upvote_count DESC, created_at DESC LIMIT 12").fetchall():
        d = dict(r)
        d["is_overdue"] = is_grievance_overdue(d)
        ward_issues.append(d)

    return templates.TemplateResponse(
        request,
        "citizen/dashboard.html",
        _ctx(request, user, my_grievances=my_grievances, ward_issues=ward_issues),
    )


@router.get("/citizen/submit", response_class=HTMLResponse)
def submit_grievance_page(
    request: Request,
    user: Optional[dict[str, Any]] = Depends(get_optional_user),
):
    if user is None:
        return RedirectResponse(url="/login", status_code=303)
    return templates.TemplateResponse(
        request,
        "citizen/submit.html",
        _ctx(request, user, categories=CIVIC_CATEGORIES, error=None),
    )


@router.post("/citizen/submit")
async def submit_grievance_form(
    request: Request,
    title: str = Form(...),
    description: str = Form(...),
    category: str = Form(...),
    ward: str = Form(...),
    pin_code: str = Form(...),
    landmark: Optional[str] = Form(default=None),
    priority: int = Form(default=3),
    is_public: Optional[str] = Form(default="on"),
    photo: Optional[UploadFile] = File(default=None),
    user: Optional[dict[str, Any]] = Depends(get_optional_user),
    db: sqlite3.Connection = Depends(get_db),
):
    if user is None:
        return RedirectResponse(url="/login", status_code=303)
    try:
        validated = GrievanceCreateRequest(
            title=title,
            description=description,
            category=category,
            ward=ward,
            pin_code=pin_code,
            landmark=landmark,
            priority=priority,
            is_public=(is_public == "on"),
        )
        saved_photo = await save_verified_image(photo)
    except HTTPException as exc:
        return templates.TemplateResponse(
            request,
            "citizen/submit.html",
            _ctx(request, user, categories=CIVIC_CATEGORIES, error=exc.detail),
            status_code=exc.status_code,
        )
    except Exception as exc:
        return templates.TemplateResponse(
            request,
            "citizen/submit.html",
            _ctx(request, user, categories=CIVIC_CATEGORIES, error=str(exc)),
            status_code=400,
        )

    ticket_code = generate_ticket_code(db)
    department = CATEGORY_TO_DEPARTMENT[validated.category]
    triage = triage_grievance_text(validated.title, validated.description, validated.category)
    now = utcnow_iso()
    db.execute(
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
    log_audit(db, int(user["id"]), "grievance_created", "grievance", ticket_code, "via_web_form")
    db.commit()
    return RedirectResponse(url=f"/grievance/{ticket_code}", status_code=303)


@router.get("/grievance/{ticket_code}", response_class=HTMLResponse)
def grievance_detail_page(
    ticket_code: str,
    request: Request,
    user: Optional[dict[str, Any]] = Depends(get_optional_user),
    db: sqlite3.Connection = Depends(get_db),
):
    row = db.execute("SELECT * FROM grievances WHERE ticket_code = ?", (ticket_code.strip().upper(),)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Grievance not found.")
    item = dict(row)
    if not item["is_public"] and (
        user is None or (user["role"] not in {"officer", "admin"} and int(item["citizen_id"]) != int(user["id"]))
    ):
        raise HTTPException(status_code=403, detail="You do not have permission to view this private grievance.")

    item["is_overdue"] = is_grievance_overdue(item)
    comments = [
        dict(c)
        for c in db.execute(
            "SELECT c.id, c.body, c.created_at, u.full_name AS author_name, u.role AS author_role "
            "FROM grievance_comments c JOIN users u ON u.id = c.author_id "
            "WHERE c.grievance_id = ? ORDER BY c.created_at ASC",
            (int(item["id"]),),
        ).fetchall()
    ]
    return templates.TemplateResponse(
        request,
        "citizen/detail.html",
        _ctx(request, user, grievance=item, comments=comments),
    )


@router.get("/citizen/chatbot", response_class=HTMLResponse)
def chatbot_page(
    request: Request,
    user: Optional[dict[str, Any]] = Depends(get_optional_user),
):
    return templates.TemplateResponse(request, "citizen/chatbot.html", _ctx(request, user))


@router.get("/officer/dashboard", response_class=HTMLResponse)
def officer_dashboard(
    request: Request,
    status_filter: Optional[str] = None,
    category_filter: Optional[str] = None,
    user: Optional[dict[str, Any]] = Depends(get_optional_user),
    db: sqlite3.Connection = Depends(get_db),
):
    if user is None:
        return RedirectResponse(url="/staff/login", status_code=303)
    if user["role"] not in {"officer", "admin"}:
        return RedirectResponse(url="/citizen/dashboard", status_code=303)

    clauses = ["1=1"]
    params: list[Any] = []
    if status_filter:
        clauses.append("status = ?")
        params.append(status_filter)
    if category_filter:
        clauses.append("category = ?")
        params.append(category_filter)

    rows = db.execute(
        f"SELECT * FROM grievances WHERE {' AND '.join(clauses)} ORDER BY priority DESC, upvote_count DESC, created_at ASC",
        tuple(params),
    ).fetchall()
    grievances = []
    for r in rows:
        d = dict(r)
        d["is_overdue"] = is_grievance_overdue(d)
        grievances.append(d)

    all_rows = [dict(r) for r in db.execute("SELECT status, sla_due_at FROM grievances").fetchall()]
    total = len(all_rows)
    resolved = sum(1 for r in all_rows if r["status"] in {"resolved", "closed"})
    overdue = sum(1 for r in all_rows if is_grievance_overdue(r))

    return templates.TemplateResponse(
        request,
        "officer/dashboard.html",
        _ctx(
            request,
            user,
            grievances=grievances,
            categories=CIVIC_CATEGORIES,
            statuses=VALID_STATUSES,
            status_filter=status_filter or "",
            category_filter=category_filter or "",
            stats={"total": total, "resolved": resolved, "open": total - resolved, "overdue": overdue},
        ),
    )
