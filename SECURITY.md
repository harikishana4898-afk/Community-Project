# Security Architecture & 14 Mandatory Guardrails

NagarMitra (Public Grievance & Civic Issue Reporting System) enforces all 14 security guardrails at the architecture level:

| # | Guardrail | Implementation in NagarMitra |
|---|---|---|
| 1 | **Server-Side Admin/Officer RBAC** | Every `/officer/*` and `/api/officer/*` route enforces `require_officer` server-side via signed session cookies + DB role lookup. Citizens receive `403 Forbidden` / redirect. |
| 2 | **IDOR Prevention** | Private grievances enforce strict `grievance.citizen_id == current_user.id` ownership checks on view, comment, reopen, and attachment endpoints (officers/admins authorized separately). |
| 3 | **Backend-Only Secrets** | `GEMINI_API_KEY`, `SESSION_SECRET_KEY`, `DATABASE_URL`, and `WEBHOOK_HMAC_SECRET` are loaded strictly in `app/config.py` from `.env` and never sent to templates or JS. |
| 4 | **Server-Side Price Verification** | **Scope Decision:** Civic grievance reporting is 100% free for Indian citizens; no checkout or payment flow exists. If paid municipal service fees are introduced later, prices must be looked up strictly from a server-side tariff table, never trusted from client payloads. |
| 5 | **Numeric Bounds Validation** | Pydantic schemas (`app/schemas.py`) enforce strict bounds: 6-digit Indian PIN codes (`100000`–`999999`), priority (`1`–`5`), pagination `limit` (`1`–`100`), and max file size (`MAX_UPLOAD_MB`). |
| 6 | **Webhook HMAC Verification** | **Scope Decision + Helper:** No payment webhooks exist, but `verify_webhook_hmac()` in `app/core/security.py` provides constant-time `hmac.compare_digest` SHA-256 verification for future SMS/WhatsApp or municipal webhook integrations. |
| 7 | **Atomic Single-Use Redemption** | Adapted for **atomic community upvotes ("Me Too")**: `GrievanceUpvote` enforces a database `UniqueConstraint("user_id", "grievance_id")` inside a single transaction so citizens cannot double-upvote or race-condition inflate priority. |
| 8 | **No Self-Assigned Admin Roles** | `/api/auth/register` and `/register` ignore any client-supplied `role` field and hardcode `role = "citizen"`. Officer/Admin accounts are provisioned strictly via `python -m app.core.seed`. |
| 9 | **Endpoint Rate Limiting** | `slowapi` throttles `/login`, `/register`, `/staff/login`, `/api/grievances`, and `/api/ai/chat` to block brute-force attacks and Gemini API abuse. |
| 10 | **AI Prompt-Injection & Domain Lock** | 3-layer defense in `app/services/ai_service.py`: (a) backend pre-filter blocking override/jailbreak patterns and >500-char payloads, (b) XML `<untrusted_citizen_message>` sandboxing + portal-only system prompt, (c) Pydantic structured JSON (`is_on_topic: bool`) with a hard server-side refusal override and zero DB write privileges. |
| 11 | **XSS Prevention & Security Headers** | Jinja2 auto-escaping enabled across all HTML templates, frontend JS uses `textContent` (never `innerHTML`), and middleware sets `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, and `Strict-Transport-Security`. |
| 12 | **Secure Image Upload Pipeline** | `app/core/uploads.py` checks byte size (<=5 MB), validates magic bytes + `Pillow` `Image.open().verify()`, re-encodes to clean JPEG/PNG to strip EXIF/embedded payloads, and saves with UUID4 filenames outside executable paths. |
| 13 | **Zero Committed Secrets** | `.gitignore` blocks `.env`, `.env.*`, `.venv/`, `*.db`, and `uploads/*` before initial commit; only sanitized `.env.example` is tracked. |
| 14 | **SQL Injection Prevention** | 100% parameterized queries via SQLAlchemy ORM (`db.query(...)` / `select(...)`); zero raw SQL string formatting. |
