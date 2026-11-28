# 🛡️ WebShield — Project File Structure (v3.0 Architecture)

Authoritative architectural reference and file map for **WebShield Security Audit & Vulnerability Assessment Platform** (`D:\Coading\WebShield`).

---

## 🌳 High-Level Repository Overview

```text
WebShield/
├── run.py                          # Unified launcher (ui, api, ui-build, scan, demo, test)
├── requirements.txt                # Python dependencies (FastAPI, Uvicorn, Pydantic, PyYAML, WebSockets, Httpx, Pytest)
├── README.md                       # Comprehensive quickstart, API documentation & 5-min demo guide
├── PRD.md                          # Initial Product Requirements Document (v2.0)
├── PRD_v3.md                       # Upgrade Product Requirements Document (v3.0)
├── FILE_STRUCTURE.md               # This architectural reference map
├── .gitignore                      # Git exclusion rules
├── .dockerignore                   # Docker exclusion rules
├── Dockerfile.backend              # Container definition for FastAPI Gateway
├── Dockerfile.frontend             # Multi-stage container for Vite production SPA & Nginx
├── Dockerfile.target               # Container definition for educational Flask target
├── docker-compose.yml              # Multi-container orchestration (target, backend, frontend)
│
├── .github/
│   └── workflows/
│       ├── ci.yml                  # Full automated CI pipeline (65 backend tests + Vitest + build)
│       └── security-scan.yml       # Sample DevSecOps CI/CD gate using --fail-on
│
├── backend/                        # Scan engine, 8 analyzers, FastAPI gateway, API routes & demo app
├── frontend_new/                   # Vite single-page application (Tokens, components, pages, state store, Vitest)
├── backup_theme/                   # Archived Streamlit theme tokens (legacy Streamlit frontend/ removed)
├── rules/                          # Declarative YAML custom security check definitions
│   └── example_django_debug.yaml
├── tests/                          # Automated Pytest suite (65/65 passing tests)
├── data/                           # SQLite persistent database (webshield.db)
└── reports/                        # Exported audit reports (JSON, HTML, CSV)
```

---

## ⚙️ 1. Backend Architecture (`backend/`)

```text
backend/
├── __init__.py                     # Backend package marker
├── scanner.py                      # Standalone CLI entry point (--url, --crawl, --fail-on, --openapi, exports)
├── vulnerable_test_app.py          # Educational Flask target app (vulnerable & --secure modes)
│
├── api/                            # FastAPI Gateway & REST/WebSocket Endpoints
│   ├── __init__.py
│   ├── main.py                     # FastAPI application factory, CORS, static SPA mount & lifespan
│   ├── schemas.py                  # Pydantic v2 schemas: ScanRequest, ScanResponse, DiffResponse, FindingSchema
│   ├── deps.py                     # FastAPI dependencies (database connections, client sessions)
│   ├── ws.py                       # WebSocket connection manager & broadcast_progress broadcaster
│   └── routes/
│       ├── __init__.py
│       ├── scan.py                 # POST /api/scan, GET /api/scans, GET /api/scans/{id}, compare, export
│       ├── recon.py                # GET /api/fingerprint, GET /api/surface
│       └── rules.py                # GET /api/rules, POST /api/rules/reload
│
├── config/                         # Centralized configurations & security payload catalogs
│   ├── __init__.py
│   ├── settings.py                 # Paths, timeouts, delays, severity weights & 8 check categories
│   └── payloads.py                 # Payloads: XSS canaries, SQLi probes, InfoDisclosure, CSRF, Redirects, CORS
│
├── core/                           # Core orchestration, crawling, scoring, persistence & analyzers
│   ├── __init__.py
│   ├── models.py                   # Dataclasses: ScanConfig, ScanTarget, Finding, ScanResult
│   ├── validator.py                # RFC URL normalization, query parser & localhost/staging safety guards
│   ├── http_client.py              # Requests session wrapper with cookie swap, rate limiting & headers
│   ├── discovery.py                # HTML parser for form extraction, input harvesting & crawling
│   ├── scoring.py                  # Deduplication, WS-XXX ID assignment, severity sorting & FP suppression
│   ├── engine.py                   # Scan coordinator (run_scan) with progress callbacks & dead port protection
│   ├── database.py                 # SQLite persistence layer (scans & findings tables)
│   ├── auth.py                     # Auth engine: AuthProfile, auto_login, IDORProfile
│   ├── api_parser.py               # OpenAPI 3.0 / Swagger schema detector & route parser
│   ├── jwt_analyzer.py             # JWT extractor, decoder, alg:none & sensitive payload inspector
│   ├── fingerprint.py              # Passive tech stack fingerprinting (server, language, framework, DB, WAF)
│   ├── surface_mapper.py           # Attack surface mapper, form extractor & JS endpoint regex extractor
│   └── yaml_rules.py               # Declarative YAML rule loader & Pydantic validation schema
│
├── checks/                         # Security Analyzers (implementing BaseCheck interface)
│   ├── __init__.py                 # Check registry exporting AVAILABLE_CHECKS
│   ├── base_check.py               # Abstract BaseCheck base class & _make_finding factory helper
│   ├── headers_check.py            # SEC-HDR: Missing HSTS, CSP, XFO, XCTO, Permissions-Policy
│   ├── cookies_check.py            # SEC-CKI: Set-Cookie HttpOnly, Secure & SameSite attributes
│   ├── xss_check.py                # SEC-XSS: Two-step canary probe + unescaped tag reflection
│   ├── sqli_check.py               # SEC-SQL: Non-destructive quote & tautology error probes (5 DB engines)
│   ├── info_disclosure.py          # SEC-INF: Stack traces, sensitive comments & path probes (/.env, /.git)
│   ├── csrf_check.py               # SEC-CSRF: Missing anti-CSRF token in forms & dangerous SameSite cookies
│   ├── open_redirect_check.py      # SEC-RDR: Unvalidated 30x HTTP redirects & meta-refresh canary redirects
│   ├── cors_check.py               # SEC-CORS: Reflected Origin, wildcard credentials & null Origin
│   ├── idor_check.py               # SEC-IDOR: Two-user differential horizontal & vertical access check
│   ├── api_fuzz_check.py           # SEC-API: SQLi & XSS injection fuzzer on OpenAPI endpoints
│   └── yaml_rules_check.py         # SEC-RULE: Dynamic execution of loaded YAML custom rules
│
└── reporting/                      # Multi-format report generators
    ├── __init__.py
    ├── cli_reporter.py             # ANSI color-coded terminal banner, progress logger, diff & summaries
    ├── json_reporter.py            # Schema-compliant JSON exporter, report loader & diff comparator
    ├── csv_reporter.py             # Excel-compatible UTF-8-SIG tabular CSV exporter
    └── html_reporter.py            # Self-contained executive HTML report builder
```

---

## 🎨 2. Modern Frontend Architecture (`frontend_new/`)

```text
frontend_new/
├── index.html                      # Root HTML entry point
├── package.json                    # Project metadata, Vite build & Vitest test scripts
├── vite.config.js                  # Vite bundler configuration & /api, /ws reverse proxy
├── vitest.config.js                # Vitest test configuration (Node environment)
├── public/
│   └── logo.svg                    # Vector shield emblem
│
├── tests/                          # Automated Vitest Suite (15/15 passed)
│   ├── chartHelpers.test.js        # Posture scoring, severity grouping, Chart.js datasets
│   ├── format.test.js              # HTML escaping, duration formatting, truncation, byte sizes
│   └── store.test.js               # Reactive pub/sub store mutations & subscription dispatches
│
└── src/
    ├── main.js                     # Application entry point (CSS imports, initStore, initRouter, health)
    ├── App.js                      # Root layout shell with Sidebar, Header, Modal & Toast
    ├── router.js                   # Hash-based client-side router with query parameter support
    ├── store.js                    # Reactive pub/sub store (theme, activeScan, scans, toast, modals)
    ├── api.js                      # REST API client wrapper (fetch)
    ├── ws.js                       # WebSocket client wrapper for live progress streaming
    │
    ├── styles/                     # Pure CSS Design System
    │   ├── tokens.css              # Theme tokens (Alabaster Light & Deep Forest Dark palettes)
    │   ├── base.css                # Typography, global resets & normalize
    │   ├── components.css          # Buttons, cards, pills, tables, drawer & toast keyframes
    │   └── layout.css              # Responsive 12-column grid system & layout containers
    │
    ├── utils/                      # Helper Functions
    │   ├── format.js               # HTML escaping, duration formatting, truncation, byte sizes
    │   └── chartHelpers.js         # Chart.js dataset builders & posture deduction algorithm
    │
    ├── components/                 # Reusable Modular UI Components (20 Components)
    │   ├── Header.js               # Top navigation header with page title, search & new scan trigger
    │   ├── Sidebar.js              # Collapsible sidebar with navigation, theme toggle & 30s gateway health ping
    │   ├── ScanLauncher.js         # Scan input form, module checkboxes, live progress & modal variant
    │   ├── PostureBanner.js        # Posture score ring (0-100), Grade badge (A-F) & scan metadata
    │   ├── KPIGrid.js              # 5 KPI summary cards (Total, High, Medium, Low/Info, Endpoints)
    │   ├── ChartsPanel.js          # Chart.js Severity Donut & Stacked Category Bar
    │   ├── RemediationQueue.js     # Priority queue showing top actionable remediations
    │   ├── FilterBar.js            # Filter bar with live badge counts, debounced search & sort
    │   ├── FindingsLedger.js       # Filterable & searchable vulnerability table with pagination
    │   ├── DetailInspector.js      # Slide-over drawer with Evidence, Remediation & Raw JSON tabs
    │   ├── ExportStation.js        # One-click export download cards with background HEAD size detection
    │   ├── ScanSelector.js         # Scan A (Baseline) and Scan B (Current) comparison dropdowns
    │   ├── DiffView.js             # Posture transition bar (Delta), 4 KPIs & 3-tab diff analysis
    │   ├── HistoryTable.js         # Historical assessment table with Load, Ledger & Delete actions
    │   ├── FingerprintPanel.js     # 6-grid tech stack card (Server, Framework, Language, DB, CDN, WAF)
    │   ├── SurfaceMapPanel.js      # Discovered routes, methods, forms & JS endpoints display
    │   └── Toast.js                # Bottom-right auto-dismissing toast notifications stack
    │
    └── pages/                      # Application Page Views (6 Pages)
        ├── Overview.js             # Security Posture Overview (Banner, KPIs, Charts, Remediation, Export)
        ├── Ledger.js               # Dedicated Findings Ledger with query param pre-filters
        ├── FixVerify.js            # Fix & Verify differential comparison page
        ├── History.js              # Audit Assessment History page with embedded reports repository
        ├── Recon.js                # Passive Reconnaissance & Attack Surface Mapping page
        └── Settings.js             # System & Gateway Settings page with Theme preview & Danger Zone
```

---

## 🧪 3. Testing Suites

- **Backend Pytest Suite (`tests/` — 65 Tests)**:
  - `test_acceptance.py`: AC-01 through AC-12 (12 tests)
  - `test_api.py`: FastAPI endpoints and WebSocket progress (11 tests)
  - `test_checks.py`: 8 core analyzers in vulnerable and secure modes (16 tests)
  - `test_auth_idor.py`: Dual-user auto-login & differential IDOR checks (5 tests)
  - `test_api_jwt.py`: OpenAPI extraction, SQLi fuzzing & JWT inspection (5 tests)
  - `test_recon.py`: Fingerprinting & JavaScript endpoint extraction (4 tests)
  - `test_engine_and_diff.py`: Deduplication, scoring, DB persistence & diff (7 tests)
  - `test_yaml_rules.py`: Custom YAML rules schemas & `--fail-on` gate (4 tests)
- **Frontend Vitest Suite (`frontend_new/tests/` — 15 Tests)**:
  - `chartHelpers.test.js`: Posture calculations & Chart.js data models (6 tests)
  - `format.test.js`: String & number formatting utilities (6 tests)
  - `store.test.js`: Pub/sub state management (3 tests)
- **Total Combined Test Suite: 80 Automated Tests (80/80 Passed).**

---

## 🛠️ 4. Tech Stack Reference

- **Backend Core:** Python 3.11+, Requests, BeautifulSoup4, SQLite3, PyYAML
- **Gateway:** FastAPI 0.115+, Uvicorn, WebSockets, Pydantic v2, HTTPX
- **Frontend:** Modern ES Modules, Vite 6, Chart.js 4, Pure CSS Custom Properties (Tokens)
- **Testing:** Pytest 8, Vitest 5
- **Containers & CI:** Docker, Docker Compose, GitHub Actions
