# NagarMitra — Public Grievance & Civic Issue Reporting System (India)

A lightweight, secure, full-stack civic grievance portal for Indian citizens built with **FastAPI**, **SQLite**, **Jinja2**, **Vanilla JavaScript**, **Pillow**, and a **3-Layer Domain-Locked Google Gemini AI Assistant**, enforcing **all 14 mandatory security guardrails**.

## Key Features
- **Citizen Portal:** File civic issues (Roads & Potholes, Garbage & Sanitation, Water Supply, Streetlights, Drainage & Sewerage, Electricity, Public Safety & Parks) with 6-digit Indian PIN code, ward, landmark, priority (`1–5`), and sanitized photo evidence.
- **Public Ticket Tracker:** Instant lookup by Ticket ID (`NM-2026-0001`) with full status timeline and before/after photo proof.
- **Community Upvotes ("Me Too"):** Atomic single-use upvotes per citizen to surface high-impact ward issues without duplicates.
- **Municipal Officer Dashboard:** Filter by status, category, or overdue SLA; update ticket status, remarks, and upload "after" proof-of-work photos.
- **Domain-Locked AI Civic Assistant:** Strictly locked to this website/app using a 3-layer defense (backend pre-filter, XML prompt-injection sandboxing, and Pydantic `is_on_topic` hard server override). Refuses off-topic queries (coding, homework, recipes, movies, politics) and prompt-injection attempts.
- **Multilingual UI Toggle:** Switch seamlessly between **English**, **हिन्दी (Hindi)**, and **ಕನ್ನಡ (Kannada)**.
- **All 14 Security Guardrails:** See `SECURITY.md` for the full audit matrix.

## Quick Start (Windows PowerShell)

```powershell
# 1. Install Python 3.11+ from https://www.python.org/downloads/ (check "Add python.exe to PATH")

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Create your local .env from env.example.txt
Copy-Item env.example.txt .env
# (Optional) Edit .env and paste your GEMINI_API_KEY from https://aistudio.google.com/apikey

# 5. Seed demo Officer, Citizen, and sample Indian civic grievances
python -m app.core.seed

# 6. Start the web server
uvicorn app.main:app --reload
```

Open **http://127.0.0.1:8000** in your browser.

### Demo Accounts (created by `python -m app.core.seed`)
- **Municipal Officer:** `officer@nagarmitra.gov.in` / `Officer@1234` (sign in at `/staff/login`)
- **Demo Citizen:** `aarav.sharma@example.in` / `Citizen@1234` (sign in at `/login`)

## Running Automated Tests
```powershell
pytest -v
# or using Python's built-in unittest:
python -m unittest discover -s tests -v
```
