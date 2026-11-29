# 🛡️ WebShield Enterprise v3.0 — Project File Structure

Authoritative architectural reference and live file map for **WebShield Security Audit & Vulnerability Assessment Platform** (`D:\Coading\WebShield`).

---

## 🌳 High-Level Repository Overview

```text
WebShield/
├── run.py                          # Unified developer launcher (api, ui, ui-build, scan, demo, test)
├── requirements.txt                # Pinned Python dependencies (FastAPI, SQLAlchemy, psycopg, PyJWT, SlowAPI, Sentry, fpdf2)
├── PRD.md                          # Updated WebShield Enterprise v3.0 Product Requirements Document
├── FILE_STRUCTURE.md               # This file map
├── README.md                       # Quickstart, CLI usage, API reference & deployment guide
├── .env.example                    # Environment template (DATABASE_URL, JWT_SECRET, GEMINI_API_KEY, SENTRY_DSN, ALLOWED_*, SMTP_*)
├── .gitignore                      # Excludes .env, node_modules, dist, DB files, backups
├── .dockerignore                   # Docker build exclusions
├── Dockerfile                      # Multi-stage single-container build (Node 20 frontend + Python 3.12 FastAPI)
├── Dockerfile.backend              # Standalone backend container
├── Dockerfile.frontend             # Standalone frontend container
├── Dockerfile.target               # Containerized educational vulnerable Flask target
├── docker-compose.yml              # Local multi-container setup
├── render.yaml                     # Render blueprint (Docker service + health check + WEBSHIELD_CLOUD_MODE=1)
├── railway.toml                    # Railway deployment config
│
├── .github/
│   └── workflows/
│       ├── ci.yml                  # Backend Pytest & CLI --fail-on gate + Frontend Vitest/build
│       ├── deploy.yml              # Production CI/CD pipeline & optional Render/Railway deploy hook
│       └── security-scan.yml       # Scheduled/PR DevSecOps security scan workflow
│
├── backend/                        # FastAPI gateway, 15 analyzers, worker, DB ORM, mailer & reporters
├── frontend_new/                   # Vite + Vanilla ES Modules responsive SPA + Vitest unit tests
├── rules/                          # Declarative YAML custom security checks
│   └── example_django_debug.yaml
├── tests/                          # Automated Pytest integration & unit suite (80 tests)
├── data/                           # Local SQLite database directory (webshield.db)
└── reports/                        # Exported audit artifacts (PDF, HTML, JSON, CSV)
```

---

## ⚙️ 1. Backend Architecture (`backend/`)

```text
backend/
├── __init__.py
├── scanner.py                      # Standalone CLI scanner (--url, --crawl, --fail-on, exports)
├── vulnerable_test_app.py          # Dual-mode (vulnerable & --secure) Flask test target
├── worker.py                       # Async background scan worker with WebSocket live progress broadcast
│
├── assets/
│   └── welcome_banner.png          # Branded Deep Forest & Mint banner embedded in Welcome emails
│
├── api/                            # FastAPI REST & WebSocket Gateway
│   ├── __init__.py
│   ├── main.py                     # FastAPI app factory, CORS, Sentry SDK, SlowAPI rate limiter, SPA static mount
│   ├── deps.py                     # Shared FastAPI dependencies
│   ├── schemas.py                  # Pydantic v2 schemas (ScanRequest, ScanResponse, DiffResponse, FindingSchema)
│   ├── ws.py                       # WebSocket live progress manager (/ws/scan/{scan_id})
│   └── routes/
│       ├── __init__.py
│       ├── auth.py                 # /api/auth/{register,login,refresh,forgot-password,reset-password,me,audit-logs}
│       ├── scan.py                 # /api/scan (async 202 / sync), /api/scans, /api/scans/{id}, /compare
│       ├── recon.py                # JWT-protected /api/fingerprint & /api/surface (enforces ALLOWED_TARGETS)
│       ├── export.py               # JWT-protected /api/scans/{id}/export/{json,html,csv,pdf}
│       ├── ai.py                   # JWT-protected /api/ai/fix (Google Gemini remediation + offline fallback)
│       └── rules.py                # /api/rules & /api/rules/reload (YAML rule inspection)
│
├── config/
│   ├── __init__.py
│   ├── settings.py                 # Auto .env loader (skipped in pytest), DB URL resolver, scanner constants
│   └── payloads.py                 # Non-destructive XSS, SQLi, LFI, SSRF, and path probes
│
├── core/
│   ├── __init__.py
│   ├── models.py                   # ScanConfig, ScanTarget, Finding, ScanResult dataclasses
│   ├── engine.py                   # Scan orchestrator with 2s fast-fail reachability guard & deduping
│   ├── discovery.py                # Same-origin crawler & form/endpoint extractor
│   ├── http_client.py              # Pooled HTTP client with cookie, timeout, and redirect controls
│   ├── validator.py                # URL validation, SSRF IP blocker, and ALLOWED_TARGETS enforcement
│   ├── database.py                 # SQLAlchemy 2.0 ORM (scans, findings, users, refresh_tokens, audit_logs, password_reset_otps)
│   ├── security.py                 # PBKDF2-HMAC-SHA256 hashing, HS256 JWT tokens, RBAC dependencies
│   ├── mailer.py                   # Gmail SMTP HTML + plain-text mailer (Welcome banner, Login alert, 6-digit OTP)
│   ├── limiter.py                  # SlowAPI per-IP rate limiter (5/min on /api/scan)
│   ├── scoring.py                  # 0–100 posture scoring & A–F grade computation
│   ├── fingerprint.py              # Passive server/framework/WAF tech-stack fingerprinter
│   ├── surface_mapper.py           # Interactive attack surface mapper (routes, forms, JS/OpenAPI endpoints)
│   ├── api_parser.py               # OpenAPI / Swagger spec parser
│   ├── auth.py                     # Authenticated session helper for IDOR/authenticated checks
│   ├── jwt_analyzer.py             # JWT weakness inspector (alg=none, missing exp, sensitive claims)
│   └── yaml_rules.py               # Custom YAML rule loader & regex matcher
│
├── checks/                         # 15 Modular Security Analyzers (AVAILABLE_CHECKS)
│   ├── __init__.py                 # Registry exporting AVAILABLE_CHECKS
│   ├── base_check.py               # Abstract BaseCheck contract
│   ├── headers_check.py            # Security headers (HSTS, CSP, X-Frame-Options, etc.)
│   ├── cookies_check.py            # HttpOnly, Secure, SameSite cookie flags
│   ├── xss_check.py                # Reflected XSS canary checks
│   ├── sqli_check.py               # Error-based SQL injection probes
│   ├── info_disclosure.py          # Exposed /.env, /.git, stack traces & comments
│   ├── csrf_check.py               # Missing anti-CSRF tokens
│   ├── open_redirect_check.py      # Unvalidated redirect parameters (+ open_redirect.py alias)
│   ├── cors_check.py               # Permissive / reflected CORS policies
│   ├── ssl_tls_check.py            # HTTPS, TLS version & certificate validation
│   ├── lfi_check.py                # Path traversal / local file inclusion probes
│   ├── ssrf_check.py               # Internal/metadata URL fetch checks
│   ├── dns_recon_check.py          # DNS & security.txt reconnaissance
│   ├── idor_check.py               # Horizontal/vertical Broken Object Level Authorization
│   ├── api_fuzz_check.py           # OpenAPI endpoint fuzzing & JWT audit
│   └── yaml_rules_check.py         # Runs declarative YAML rules from rules/
│
└── reporting/
    ├── __init__.py
    ├── cli_reporter.py             # Terminal table summary formatter
    ├── json_reporter.py            # Machine-readable JSON report exporter
    ├── html_reporter.py            # Standalone styled HTML report exporter
    ├── csv_reporter.py             # Spreadsheet-ready CSV exporter
    └── pdf_reporter.py             # Executive PDF report generator (fpdf2)
```

---

## 🎨 2. Frontend Architecture (`frontend_new/`)

Built with **Vite + Vanilla ES Modules + Chart.js**, featuring a mobile-responsive layout (`<768px`) and strict Auth Gate:

```text
frontend_new/
├── index.html                      # Entry HTML with mobile viewport meta & fonts
├── package.json                    # Vite 6 + Chart.js + Vitest scripts
├── vite.config.js                  # Dev proxy (/api, /ws -> 127.0.0.1:8000) & build config
│
├── src/
│   ├── main.js                     # App bootstrap entry point
│   ├── App.js                      # Auth-gated shell, layout coordinator & modal host
│   ├── router.js                   # Hash-based SPA router
│   ├── store.js                    # Pub/Sub state store, theme/font persistence, dynamic origin apiUrl
│   ├── api.js                      # Fetch client with Bearer JWT, token refresh & Blob export downloads
│   ├── ws.js                       # Native WebSocket client for live scan progress
│   │
│   ├── styles/
│   │   ├── tokens.css              # 60-30-10 Deep Forest & Mint palette tokens (Light/Dark + typography scale)
│   │   ├── base.css                # Global resets, touch targets, overflow-x guards
│   │   ├── layout.css              # Sidebar, acrylic header, responsive grids
│   │   └── components.css          # Cards, modals, tables/card views, drawer, account dropdown, eye toggle
│   │
│   ├── utils/
│   │   ├── format.js               # HTML escaping, durations, byte sizes, grade colors
│   │   └── chartHelpers.js         # Chart.js severity/category dataset transformers
│   │
│   ├── components/
│   │   ├── Sidebar.js              # Navigation sidebar + mobile slide-in drawer + Quick Audit card
│   │   ├── Header.js               # Search (Ctrl+K), gateway pill, notifications & Account Menu (Switch/Add/Logout)
│   │   ├── LoginModal.js           # Sign In / Sign Up / Forgot Password OTP modal with password visibility toggle
│   │   ├── PostureBanner.js        # Security score ring, grade pill, logged-in user greeting
│   │   ├── KPIGrid.js              # Summary severity & scan duration cards
│   │   ├── ChartsPanel.js          # Severity donut & category breakdown bar charts
│   │   ├── ActivityFeed.js         # Live audit activity feed
│   │   ├── RecentScanStrip.js      # Recent target quick-switch strip
│   │   ├── RemediationQueue.js     # Prioritized top findings remediation list
│   │   ├── ScanLauncher.js         # Quick scan modal launcher
│   │   ├── FilterBar.js            # Severity, category & search filter controls
│   │   ├── FindingsLedger.js       # Findings table (desktop) & card view (mobile)
│   │   ├── DetailInspector.js      # Finding drawer (slide-over desktop / full-screen mobile) + AI Fix tab
│   │   ├── ExportStation.js        # Authenticated PDF/HTML/JSON/CSV export cards with size probe
│   │   ├── ScanSelector.js         # Baseline vs. Target scan picker for diff comparison
│   │   ├── DiffView.js             # Posture transition bar, 4 diff KPIs, HTML Fix Certificate & 3-tab diff tables
│   │   ├── HistoryTable.js         # Paginated audit history + mobile icon actions + authenticated exports
│   │   ├── FingerprintPanel.js     # Tech-stack fingerprint cards
│   │   ├── SurfaceMapPanel.js      # Discovered routes & forms explorer
│   │   └── Toast.js                # Toast notification manager
│   │
│   └── pages/
│       ├── Overview.js             # #/overview — Main executive dashboard
│       ├── ThreatMonitor.js        # #/threats — Live threat & severity monitor
│       ├── ScanAnalyze.js          # #/scan — Full scan configuration, live progress & CLI preview
│       ├── Ledger.js               # #/ledger — Filterable vulnerability ledger + detail inspector
│       ├── FixVerify.js            # #/verify — Differential fix verification & certificate page
│       ├── Recon.js                # #/recon — Fingerprinting & attack surface mapping
│       ├── History.js              # #/history — Audit history & report downloads
│       └── Settings.js             # #/settings — Theme, font size, gateway health test & preferences
│
└── tests/                          # Vitest Frontend Unit Tests (15 tests)
    ├── chartHelpers.test.js
    ├── format.test.js
    └── store.test.js
```

---

## 🧪 3. Test Suite (`tests/`) — 80 Passing Tests

```text
tests/
├── conftest.py                     # Session fixture managing vulnerable_test_app (vuln / --secure modes)
├── test_acceptance.py              # 12 end-to-end acceptance tests (AC-01 through AC-12)
├── test_advanced_checks.py         # SSL/TLS, LFI, SSRF, and DNSRecon unit tests
├── test_ai_fix.py                  # AI remediation endpoint auth & fallback tests
├── test_api.py                     # FastAPI REST, recon, diff, exports & WebSocket integration tests
├── test_api_jwt.py                 # OpenAPI parser, API fuzzer & JWT inspector tests
├── test_async_queue.py             # Async 202 scan queue & polling verification
├── test_auth_idor.py               # Authenticated scan engine & IDOR detection tests
├── test_auth_jwt.py                # JWT auth, RBAC, Cloud Mode hardening & 6-digit OTP reset tests
├── test_checks.py                  # Core analyzer unit tests (Headers, Cookies, XSS, SQLi, Info, CSRF, Redirect, CORS)
├── test_engine_and_diff.py         # Deduplication, sorting, DB persistence & diff comparison tests
├── test_pdf_export.py              # Authenticated PDF report generation test
├── test_recon.py                   # Tech-stack fingerprinting & attack surface mapping tests
├── test_ssrf_ratelimit.py          # Cloud SSRF/metadata blocking, ALLOWED_TARGETS & rate limit tests
└── test_yaml_rules.py              # YAML custom rule loader & CLI --fail-on exit code tests
```
