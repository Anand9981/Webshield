# 🛡️ WebShield Enterprise Security Audit & Vulnerability Assessment Platform (v3.0)

Automated web application security scanner and attack surface mapping platform built for **authorized security audits, DevSecOps pipelines, and penetration testing verification**.

> ⚠️ **Authorized targets only.** Scan localhost or explicitly authorized staging environments. Unauthorized scanning is strictly illegal.

---

## ⚡ Highlights & Key Capabilities (v3.0)

- **Decoupled Architecture:** High-throughput async **FastAPI** gateway (`backend/api/`) coupled with a fast, modern **Vite + ES Module** single-page application (`frontend_new/`).
- **Live Real-Time Streaming:** WebSocket protocol (`/ws/scan/{scan_id}`) broadcasting check progress and scan stages in real time.
- **8 Modular Security Analyzers:**
  - `HeadersCheck`: Missing HSTS, CSP, XFO, XCTO, Permissions-Policy, Referrer-Policy, and server banner leakage.
  - `CookiesCheck`: Missing `HttpOnly`, `Secure`, and `SameSite` flags.
  - `XSSCheck`: Multi-step canary reflection and unescaped HTML tag injection.
  - `SQLiCheck`: Non-destructive quote & tautology error signatures across 5 database engines (SQLite, MySQL, PostgreSQL, MSSQL, Oracle).
  - `InfoDisclosureCheck`: Stack traces, database exception strings, source comments, and sensitive file probes (`/.env`, `/.git`).
  - `CSRFCheck`: Anti-CSRF token absence in state-modifying forms and dangerous cookie combinations (`SameSite=None` without `Secure`).
  - `OpenRedirectCheck`: Unvalidated 30x HTTP redirects and meta-refresh redirection canaries.
  - `CORSCheck`: Origin reflection, arbitrary origin reflection, credentials allowed with wildcard, and null-origin bypasses.
- **Differential IDOR Access Engine:** Dual-user automated login (`AuthProfile`) and differential endpoint authorization auditing (`IDORProfile`) detecting horizontal and vertical privilege escalations.
- **API Security Suite:**
  - Automated OpenAPI 3.0 / Swagger schema detection and ingestion.
  - API parameter fuzzing for SQLi and XSS vulnerabilities.
  - JWT Security Inspector detecting `alg: none`, missing expirations (`exp`), excessive validity lifetimes, and sensitive claims leaks.
- **Passive Reconnaissance & Surface Mapping:**
  - Tech stack fingerprinting: Web servers, languages, frameworks, database signatures, CDN, and WAF identification.
  - Attack surface discovery: Discovered HTTP routes, form parameters, and regex-extracted JavaScript API endpoints (`/api/...`).
- **Declarative YAML Rules Engine:** Custom security check catalog loaded dynamically from `rules/` supporting regex, headers, status codes, JSONPath, and latency validations.
- **DevSecOps CI Quality Gate:** Enforceable `--fail-on {critical,high,medium,low,info}` exit code mechanism with GitHub Actions CI pipeline (`.github/workflows/ci.yml`).
- **Fix Verification Engine:** Historical scan comparison computing posture score deltas, **Resolved (Fixed)**, **Persistent (Unfixed)**, and **Regressions (New)**.
- **Multi-Format Export Station:** Instant report downloads in **JSON**, executive **HTML**, and spreadsheet **CSV** formats.
- **Docker Compose Deployment:** Production-ready containerized environment with 3 services (backend, frontend, test target).

---

## 🏛️ Architecture Overview

```text
               ┌────────────────────────────────────────────────────────┐
               │        Modern Frontend (Vite + ES Modules)             │
               │   Overview • Ledger • Verify • Recon • History • Setup │
               └───────────┬────────────────────────────────┬───────────┘
                           │ HTTP REST                      │ WebSocket
                           ▼                                ▼
┌───────────────────────────────────────────────────────────────────────────────┐
│                           FastAPI Gateway (Port 8000)                         │
│  /api/health • /api/scan • /api/scans • /api/fingerprint • /api/surface • /ws │
└───────────┬───────────────────────────────────────────────┬───────────────────┘
            │ Orchestration                                 │ Ingestion & Rules
            ▼                                               ▼
┌───────────────────────────────┐               ┌───────────────────────────────┐
│       Core Scan Engine        │               │   Advanced Engine Suite       │
│  Crawler • Scoring • SQLite   │               │   Auth/IDOR • OpenAPI/JWT     │
│  8 Analyzers (Headers → CORS) │               │   Fingerprinting • YAML Rules │
└───────────┬───────────────────┘               └───────────────────────────────┘
            │
            ▼ Target Probes
┌───────────────────────────────────────────────┐
│      Educational Target App (Port 5000)       │
│        (Vulnerable Mode / Secure Mode)        │
└───────────────────────────────────────────────┘
```

---

## 🚀 Quick Start

### 1. Prerequisites & Installation

```bash
# Clone repository and enter directory
cd WebShield

# Install backend dependencies
pip install -r requirements.txt

# Install frontend dependencies
cd frontend_new
npm install
cd ..
```

### 2. Start Full Platform (UI + API + Target Demo)

Open two terminal windows:

**Terminal 1 — Target Demo Application (Vulnerable Target):**
```bash
python run.py demo
# Runs vulnerable Flask target on http://127.0.0.1:5000
```

**Terminal 2 — WebShield Platform (FastAPI Gateway + Vite Frontend):**
```bash
python run.py ui
# Starts FastAPI gateway on http://127.0.0.1:8000
# Starts Vite frontend on http://127.0.0.1:5173
```

Open your browser to: **`http://localhost:5173`**

---

## 💻 CLI Commands & Unified Launcher (`run.py`)

| Command | Action |
| :--- | :--- |
| `python run.py ui` | Launches FastAPI gateway (port 8000) + Vite dev server (port 5173) with graceful Ctrl+C shutdown. |
| `python run.py api` | Launches FastAPI gateway only (for backend-only development). |
| `python run.py ui-build` | Builds production SPA (`npm run build`) and serves via FastAPI static mount. |
| `python run.py demo` | Runs educational vulnerable Flask target on port 5000. |
| `python run.py demo --secure` | Runs remediated/hardened target on port 5000. |
| `python run.py scan [args...]` | Runs standalone CLI vulnerability scanner (`backend/scanner.py`). |
| `python run.py test [args...]` | Runs the full 65-test automated pytest suite. |

### Standalone CLI Scanner Flags (`backend/scanner.py`)
```bash
# Comprehensive scan with crawl across all 8 analyzers:
python backend/scanner.py --url http://127.0.0.1:5000 --crawl

# Scan with DevSecOps CI Quality Gate (fail build if High or Critical found):
python backend/scanner.py --url http://127.0.0.1:5000 --fail-on high

# Export audit findings to JSON, HTML, and CSV:
python backend/scanner.py --url http://127.0.0.1:5000 --json-out report.json --html-out report.html --csv-out report.csv

# Ingest OpenAPI documentation and fuzz API routes:
python backend/scanner.py --url http://127.0.0.1:5000 --api-auto-detect

# Load custom YAML detection rules catalog:
python backend/scanner.py --url http://127.0.0.1:5000 --rules-dir rules/
```

---

## 📡 REST API & WebSocket Documentation

The FastAPI gateway exposes interactive Swagger documentation at **`http://127.0.0.1:8000/docs`**.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Gateway status and engine version (`v3.0`). |
| `POST` | `/api/scan` | Trigger a new security audit (supports crawler, checks, auth & IDOR profiles). |
| `GET` | `/api/scans` | List all historical scan runs saved in SQLite. |
| `GET` | `/api/scans/{id}` | Hydrate full scan findings, posture score, and metadata. |
| `DELETE` | `/api/scans/{id}` | Delete a scan run from the persistent database. |
| `GET` | `/api/scans/compare?a={id}&b={id}` | Differential comparison computing Resolved, Persistent, and Regressions. |
| `GET` | `/api/scans/{id}/export/{json\|html\|csv}` | Export scan results in requested format. |
| `GET` | `/api/fingerprint?url={target}` | Passive technology fingerprinting (Server, Framework, DB, CDN, WAF). |
| `GET` | `/api/surface?url={target}` | Attack surface map with discovered routes, forms, and JS endpoints. |
| `GET` | `/api/rules` | List all loaded declarative YAML rules. |
| `POST` | `/api/rules/reload` | Hot-reload YAML rules from the `rules/` directory. |
| `WS` | `/ws/scan/{scan_id}` | Real-time WebSocket live scan progress stream. |

---

## 🐳 Docker Deployment

To run the entire platform with zero local dependencies:

```bash
docker-compose up --build
```

- **Frontend UI:** `http://localhost:5173`
- **FastAPI Gateway:** `http://localhost:8000`
- **Vulnerable Target:** `http://localhost:5000`

---

## 🧪 Comprehensive Automated Test Suites

WebShield maintains complete end-to-end regression testing across both frontend and backend.

### 1. Backend Pytest Suite (65/65 Passing)
```bash
pytest tests/ -v
```

**Test Coverage Breakdown:**
- **`tests/test_acceptance.py` (12 Tests — AC-01 to AC-12)**:
  - `test_ac01_vulnerable_scan_detects_all`: Full scan on vuln target detects all seeded issues.
  - `test_ac02_secure_scan_drops_high_medium`: Hardened target produces 0 High/Critical findings.
  - `test_ac03_dead_port_exits_cleanly`: Dead ports fail fast in `< 5s`.
  - `test_ac04_exports_created`: Valid JSON and HTML created on disk.
  - `test_ac05_fix_check_diff`: Diff engine identifies resolved vulnerabilities.
  - `test_ac06_csrf_analyzer_detects_missing_token`: Form anti-CSRF token verification.
  - `test_ac07_open_redirect_detects_param`: Parameter-based and meta-refresh redirection detection.
  - `test_ac08_cors_detects_reflected_origin`: Dangerous Origin reflection & credentials handling.
  - `test_ac09_idor_detects_horizontal_access`: Multi-user differential access authorization check.
  - `test_ac10_openapi_ingestion_extracts_routes`: Automated OpenAPI 3.0 route parser.
  - `test_ac11_jwt_inspector_flags_alg_none`: Insecure `alg: none` JWT token detection.
  - `test_ac12_fail_on_high_exits_correctly`: CI gate exits `1` on vuln target, `0` on secure target.
- **`tests/test_api.py` (11 Tests)**: FastAPI endpoints (`/api/health`, `/api/scan`, `/api/scans`, exports, `/api/compare`, `/api/fingerprint`, `/api/surface`, `/ws/scan`).
- **`tests/test_checks.py` (16 Tests)**: All 8 analyzers verified in vulnerable and secure modes.
- **`tests/test_auth_idor.py` (5 Tests)**: Login flows, horizontal/vertical IDOR detection.
- **`tests/test_api_jwt.py` (5 Tests)**: OpenAPI extraction, parameter fuzzing, JWT inspection.
- **`tests/test_recon.py` (4 Tests)**: Passive fingerprinting & JavaScript endpoint regex extraction.
- **`tests/test_engine_and_diff.py` (7 Tests)**: Deduplication, scoring, DB persistence, diff comparator.
- **`tests/test_yaml_rules.py` (4 Tests)**: Dynamic YAML rule schemas & `--fail-on` gate.

### 2. Frontend Vitest Suite (15/15 Passing)
```bash
cd frontend_new
npm test
```
- `chartHelpers.test.js`: Posture scoring algorithm, severity grouping, Chart.js dataset formats.
- `format.test.js`: HTML entity escaping, duration formatting (ms/s), string truncation, byte sizes.
- `store.test.js`: Reactive pub/sub store state mutations and subscriber dispatching.

---

## ⏱️ 5-Minute Evaluation Demo Walkthrough

| Time | Action | Demonstration Highlight |
| :--- | :--- | :--- |
| **0:00–0:30** | Open `http://localhost:5173` | Toggle theme (Alabaster Light ➔ Deep Forest Dark) via Sidebar/Header. Observe smooth token transitions. |
| **0:30–1:30** | Click **+ New Scan** in Header | Target `http://127.0.0.1:5000` ➔ Click **Launch Security Audit**. Watch WebSocket progress bar stream module transitions (Headers ➔ Cookies ➔ XSS ➔ SQLi ➔ CSRF ➔ Redirect ➔ CORS) completing in ~1.1s. |
| **1:30–2:30** | Inspect Overview Dashboard | Observe Posture Score Ring (59/100, Grade C), KPI summary grid, Chart.js Severity Donut, and Stacked Category Bar. |
| **2:30–3:30** | Navigate to **Vulnerability Ledger** | Filter by "High" severity. Click an **XSS** finding ➔ Slide-over **Detail Inspector** drawer opens. Review Evidence tab (red regex pattern highlight), Remediation tab ("Copy Fix"), and Raw JSON tab. Press `Escape` to close. |
| **3:30–4:00** | Export Audit Reports | In Overview or Ledger, click **Download HTML** in the Export Station to open the self-contained executive report. Also download machine-readable JSON. |
| **4:00–5:00** | Fix Verification Engine | In terminal, start the hardened target: `python backend/vulnerable_test_app.py --secure`. Run a second scan from UI. Navigate to **Fix Verification (`#/verify`)**, select Scan #1 and Scan #2, and observe Posture Delta (+41 pts), Grade C ➔ Grade A, and the categorized Resolved findings list. |

*Note: The platform is completely self-contained and operates 100% offline with zero external network dependencies.*
