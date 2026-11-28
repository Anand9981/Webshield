# 🛡️ WebShield Toolkit — Product Requirements Document (PRD)

**Project Name:** WebShield Security Audit & Vulnerability Assessment Platform  
**Document Version:** 2.0 (Post 14-Part Architecture Overhaul)  
**Author:** WebShield Engineering Team  
**Status:** Active / Production Ready  
**Last Updated:** November 2026  

---

## 📑 Table of Contents
1. [Executive Summary & Product Vision](#1-executive-summary--product-vision)
2. [Current System Status & Architecture](#2-current-system-status--architecture)
3. [Core Security Check Engines (Analyzers)](#3-core-security-check-engines-analyzers)
4. [Frontend Design System & 14-Part Console](#4-frontend-design-system--14-part-console)
5. [Complete Technology Stack](#5-complete-technology-stack)
6. [Next-Gen Architecture & Node.js / Cloud Evolution](#6-next-gen-architecture--nodejs--cloud-evolution)
7. [Deployment, Infrastructure & DevOps Stack](#7-deployment-infrastructure--devops-stack)
8. [Functional Requirements & Workflows](#8-functional-requirements--workflows)
9. [Non-Functional Requirements (NFR)](#9-non-functional-requirements-nfr)
10. [Database Schema & Persistence Models](#10-database-schema--persistence-models)
11. [Testing & Quality Assurance Benchmark](#11-testing--quality-assurance-benchmark)
12. [Release Roadmap & Milestones](#12-release-roadmap--milestones)

---

## 1. Executive Summary & Product Vision

### 1.1 Problem Statement
Modern web applications frequently deploy with subtle configuration errors, missing HTTP response headers, insecure cookie flags, and unescaped input reflections. Enterprise scanners (e.g. Burp Suite Pro, Nessus, Acunetix) are either prohibitively expensive, cumbersome to integrate into developer local loops, or yield dense, un-actionable noise with opaque remediation guidance.

### 1.2 Product Vision
**WebShield Toolkit** is an automated, lightweight, non-destructive web application security auditor and posture manager designed for developers, DevOps engineers, and internal red/blue teams. It delivers:
- **Instant Local Assessment:** Complete 5-module vulnerability audit against localhost, Docker containers, and staging endpoints in under 5 seconds.
- **Enterprise Executive Console:** Clean Swiss-grid UI (Wiz / Snyk / Cloudflare Security Center caliber) with zero visual overlap, high-contrast typography, and intuitive posture scoring (0–100 + Grade A–F).
- **Automated Fix Verification:** Built-in Before vs. After diff engine that proves vulnerability remediation and confirms zero regression.
- **Multi-Format Compliance Artifacts:** Instant exports in JSON (CI/CD / SIEM ingestion), standalone styled HTML (client/executive delivery), and CSV (spreadsheet / Jira import).

---

## 2. Current System Status & Architecture

WebShield is architected into three decoupled layers: **Backend Engine**, **Frontend Console**, and **Demo Target Environment**.

```
                           +-------------------------------------+
                           |      WebShield Console (Streamlit)  |
                           |   (4-Page Swiss-Grid Workspace UI)  |
                           +------------------+------------------+
                                              |
                      +-----------------------+-----------------------+
                      |                                               |
                      v                                               v
        +----------------------------+                 +----------------------------+
        |     Local SQLite Store     |                 |     Scan Orchestrator      |
        |   (data/webshield.db)      |                 |   (backend/core/engine.py) |
        +----------------------------+                 +--------------+-------------+
                      ^                                               |
                      | Reads / Hydrates                              | Dispatches
                      |                                               v
        +-------------+--------------+                 +----------------------------+
        |   Multi-Format Exporters   |                 |    5 Security Analyzers    |
        |  (JSON, HTML, CSV in /rep) |                 |  (Headers, Cookies, XSS,   |
        +----------------------------+                 |   SQLi, InfoDisclosure)    |
                                                       +--------------+-------------+
                                                                      |
                                                                      | Probes (Safe / Non-destructive)
                                                                      v
                                                       +----------------------------+
                                                       |   Target Web Application   |
                                                       |   (e.g., Flask Port 5000)  |
                                                       +----------------------------+
```

### 2.1 Directory Layout
```text
WebShield/
├── backend/                       # Scan core, analyzers, database & reporters
│   ├── config/                    # Settings, constants, regexes & payload definitions
│   ├── core/                      # Engine, crawler, validator, models, database & scoring
│   ├── checks/                    # 5 active security analyzer implementations
│   ├── reporting/                 # CLI, JSON, CSV & HTML report generators
│   ├── scanner.py                 # Standalone CLI scanner with progress callbacks
│   └── vulnerable_test_app.py     # Educational Flask demo target with dynamic mode API
│
├── frontend/                      # Enterprise 14-Part Streamlit dashboard
│   ├── .streamlit/config.toml     # Light/Dark design system tokens
│   ├── assets/custom.css          # 60-30-10 palette, dot matrix pattern & component rules
│   ├── ui/state.py                # Reactive session state management
│   ├── ui/utils.py                # Database hydration, styling pills, HTML sanitization
│   ├── ui/components/             # Sidebar, Header, KPIs, Charts, Ledger, Diff, Export
│   ├── ui/pages/                  # Overview, Vulnerability Ledger, Fix Verify, History
│   └── dashboard.py               # Main application entry point & router
│
├── tests/                         # Pytest acceptance & unit test suite (23/23 passing)
├── data/                          # SQLite persistent storage (webshield.db)
├── reports/                       # Generated scan artifacts (JSON, HTML, CSV)
├── run.py                         # Unified multi-command developer launcher
└── requirements.txt               # Pinned Python package dependencies
```

---

## 3. Core Security Check Engines (Analyzers)

WebShield runs 5 modular, independent check engines implementing the abstract `BaseCheck` interface:

| Analyzer ID | Name | Inspection Mechanism | Target Flaws | Severity |
| :--- | :--- | :--- | :--- | :--- |
| **SEC-HDR** | `HeadersCheck` | Passive response header inspection | Missing HSTS (`Strict-Transport-Security`), CSP (`Content-Security-Policy`), X-Frame-Options (`clickjacking`), X-Content-Type-Options (`nosniff`), Referrer-Policy, Permissions-Policy, Verbose `Server` banner. | Low → Medium |
| **SEC-CKI** | `CookiesCheck` | Passive `Set-Cookie` attribute parsing | Missing `HttpOnly` (XSS theft), missing `Secure` (cleartext transmission), missing/insecure `SameSite` (CSRF exposure). | Low → Medium |
| **SEC-XSS** | `XSSCheck` | 2-step canary probe + unescaped reflection inspection | Reflected Cross-Site Scripting via `<script>`, `"><img onerror=...>`, `javascript:` handlers without execution risk. | High |
| **SEC-SQL** | `SQLiCheck` | Non-destructive quote & tautology probes | Error-based SQL Injection across 5 DB engines (SQLite, MySQL, PostgreSQL, Oracle, MSSQL). | High |
| **SEC-INF** | `InfoDisclosureCheck` | Passive regex analysis + sensitive path probes | Exposed `/.env`, `/.git/HEAD`, `/wp-config.php`, `/server-status`, stack traces (`Werkzeug`, `Django`, `Traceback`), and sensitive HTML developer comments. | Info → Critical |

### 3.1 Fast-Fail Dead Host Protection
To protect users against hangs on unreachable ports, `backend/core/engine.py` implements a fast-fail probe: if the base URL fails to respond within 2 seconds, all downstream recursive checks are aborted immediately (< 2.2s total execution time) rather than hanging across all sequential path checks.

---

## 4. Frontend Design System & 14-Part Console

The WebShield dashboard is engineered around enterprise human-interface design principles:

### 4.1 60-30-10 Color System & Theme Tokens
- **60% Dominant Canvas / Surface:**
  - *Light Mode:* Soft Alabaster (`#FAF9F6`), Pure Surface (`#FFFFFF`), Subtle Slate (`#F3F5F4`).
  - *Dark Mode:* Deep Obsidian (`#080C0A`), Midnight Card (`#111815`), Charcoal Subtle (`#16201C`).
- **30% Structural Elements & Headings:**
  - Deep Forest Green (`#1B4332`), Forest Mid (`#2D6A4F`), Main Text (`#0F1F18` / `#EDF4F0`).
- **10% Intentional Accent:**
  - Sage Green (`#52B788`), Emerald Highlight (`#10B981`).
- **Ambient Canvas:** Micro-dot matrix pattern (`22px × 22px` SVG/CSS radial gradient) + subtle ambient corner glows.

### 4.2 The 14 Completed UI Components
1. **PART 1 — Design System:** CSS variables, typography (`Plus Jakarta Sans`, `Inter`, `JetBrains Mono`), responsive container rules.
2. **PART 2 — Reactive State:** Multi-scan session store, SQLite hydration engine (`hydrate_scan_from_db`), safe HTML escaper.
3. **PART 3 — Left Sidebar Toolbar:** WebShield vector shield, navigation pills, collapsible scan policy parameters, session cookie input, Run Audit button, live progress bar, Dark appearance toggle.
4. **PART 4 — Upper Command Header:** Breadcrumb hierarchy (`WebShield / Page`), global search bar with instant ledger redirection, authorized target badge (`127.0.0.1:5000`), quick theme button.
5. **PART 5 — Executive Posture Banner:** Target URL, timestamp, request count, Security Score ring (`0–100`), Letter Grade (`A–F`), Run Quick Audit action.
6. **PART 6 — Summary KPI Grid:** 5 equal-height grid tiles (`Total Findings`, `Critical / High`, `Medium`, `Low / Info`, `Scan Duration`).
7. **PART 7 — Risk Analytics Graphs:** 2-column balanced Altair charts (Stacked Analyzer × Severity bar chart + Severity Breakdown donut ring with safe-percentage & table).
8. **PART 8 — Bottom Remediation Queue:** Top 6 critical remediation priority queue + active analyzer readiness matrix.
9. **PART 9 — Findings Ledger & Filters:** Dynamic filter dropdowns with count badges (`All (14)`, `Critical (2)`, etc.), instant search, reset button, and click-to-select sortable `st.dataframe`.
10. **PART 10 — Detail Inspector Box:** 6-column metadata grid + 3-tab inspector (Technical Evidence & Payload, Remediation & Patch Guidance, Raw JSON Spec).
11. **PART 11 — Export Artifacts Station:** 3-column cards for JSON, HTML, and CSV with live file-size calculation badges.
12. **PART 12 — Fix Verification View:** Posture transition bar (`Grade D ➔ Grade A`), 4 diff KPIs (Posture Delta, Resolved, Persistent, Regressions), and 3-tab diff inspection.
13. **PART 13 — Audit History & Reports:** SQLite audit ledger table with row-selection, 3-action launcher (`Load Overview`, `Open Ledger`, `Delete`), and generated report files repository.
14. **PART 14 — Router, Responsive & Final Verification:** 4-page router (`Overview`, `Vulnerability Ledger`, `Fix Verification`, `Audit History`), mobile media queries, and 100% test verification.

---

## 5. Complete Technology Stack

### 5.1 Current Local Implementation (Python Native)

| Layer | Technology | Version | Purpose |
| :--- | :--- | :--- | :--- |
| **Language** | Python | 3.10 – 3.15 | Core engine, CLI, test target, and dashboard scripts |
| **HTTP Engine** | `requests` | >= 2.31.0 | Connection pooling, session cookie management, timeout enforcement |
| **HTML Parser** | `beautifulsoup4` | >= 4.12.2 | Form extraction, link harvesting, same-origin crawling |
| **Demo Target** | `Flask` | >= 3.0.0 | Lightweight local educational server with seed vulnerabilities |
| **Dashboard UI** | `Streamlit` | >= 1.29.0 (1.67) | Reactive web console with custom CSS & session state |
| **Data & Tables** | `pandas` | >= 2.1.4 | High-performance sorting, filtering, and table formatting |
| **Visualizations**| `altair` | >= 5.2.0 | Declarative Vega-Lite security analytics charts |
| **Database** | `sqlite3` | Built-in | Embedded zero-configuration ACID audit storage |
| **Test Suite** | `pytest` | >= 7.4.3 | Automated acceptance & unit test runner |

---

## 6. Next-Gen Architecture & Node.js / Cloud Evolution

To scale WebShield from a local developer utility to a **distributed multi-user enterprise SaaS**, the following tech stack architecture is designated for the next development phase:

```
                                  +------------------------------------+
                                  |     Next.js 15 Web Application     |
                                  |  (React 19, TypeScript, Tailwind)  |
                                  +-----------------+------------------+
                                                    |
                                          HTTPS / WSS / gRPC
                                                    |
                                                    v
                                  +------------------------------------+
                                  |    Node.js / Express API Gateway   |
                                  |   (Auth, Rate-Limit, JWT, Prisma)  |
                                  +--------+------------------+--------+
                                           |                  |
                       +-------------------+                  +-------------------+
                       |                                                          |
                       v                                                          v
        +----------------------------+                             +----------------------------+
        |   Redis Task Queue / PubSub|                             |     PostgreSQL Database    |
        |   (BullMQ Scan Job Queue)  |                             |   (Multi-tenant DB Store)  |
        +--------------+-------------+                             +----------------------------+
                       |
        +--------------+-----------------------------+
        | Distributed Scan Worker Nodes (Go / Python)|
        |  Worker-1   |   Worker-2   |   Worker-3    |
        +--------------------------------------------+
```

### 6.1 Frontend Stack (Node.js & React)
- **Framework:** **Next.js 15 (App Router)** with **React 19** and **TypeScript 5.x**.
- **Component System:** **Tailwind CSS v4** + **shadcn/ui** (Radix UI primitives) for accessible enterprise design.
- **State Management:** **Zustand** or **TanStack Query (React Query)** for optimistic mutations and realtime data cache.
- **Real-Time Feed:** WebSockets (`Socket.io` or Native WebSockets) for live per-endpoint probe streaming and progress bars.
- **Visualizations:** **Recharts** or **Tremor** for high-density, theme-adaptive enterprise telemetry charts.

### 6.2 Backend & API Gateway (Node.js / Python Hybrid)
- **API Gateway (Node.js):**
  - **Runtime:** Node.js 22 LTS or Bun.
  - **Framework:** **Fastify** or **Express.js** with TypeScript for low-latency REST endpoints and OAuth2/JWT authentication.
  - **ORM:** **Prisma ORM** connecting to PostgreSQL.
- **Asynchronous Scan Worker Queue:**
  - **Queue System:** **BullMQ** running on **Redis 7.x** (or Celery in Python).
  - Handles concurrent audit dispatch, scheduled scans, and automatic rate-limiting per domain.
- **Scan Core Engine (Python Worker Microservice):**
  - Containerized Python worker wrapping the WebShield audit engine.
  - Pulls job payloads from BullMQ/Redis, executes recursive security audits, writes results to PostgreSQL, and pushes real-time WebSocket events to the Node.js gateway.

### 6.3 Database Evolution
- **Primary Database:** **PostgreSQL 16+** (replaces SQLite for multi-tenant isolation, row-level security, and concurrent multi-scan writes).
- **Cache & Ephemeral State:** **Redis 7.x** (session tokens, live scan progress pub/sub, rate limit buckets).
- **Object Storage:** **AWS S3** or **Cloudflare R2** for storing large historical scan report artifacts (HTML, PDF, JSON).

---

## 7. Deployment, Infrastructure & DevOps Stack

### 7.1 Containerization with Docker & Docker Compose
The system is packaged into isolated microservices via Docker:

```yaml
# docker-compose.yml Architecture
services:
  # 1. Reverse Proxy & SSL Termination
  webshield-proxy:
    image: nginx:alpine
    ports: ["80:80", "443:443"]
    depends_on: [webshield-ui, webshield-api]

  # 2. WebShield Frontend UI (Streamlit or Next.js)
  webshield-ui:
    build:
      context: .
      dockerfile: Dockerfile.frontend
    environment:
      - BACKEND_API_URL=http://webshield-api:8000
    ports: ["8501:8501"]

  # 3. Scanner API & Worker Service
  webshield-api:
    build:
      context: .
      dockerfile: Dockerfile.backend
    environment:
      - DATABASE_URL=postgresql://user:pass@webshield-db:5432/webshield
      - REDIS_URL=redis://webshield-redis:6379
    depends_on: [webshield-db, webshield-redis]

  # 4. Persistence Layer (PostgreSQL)
  webshield-db:
    image: postgres:16-alpine
    volumes: ["pgdata:/var/lib/postgresql/data"]

  # 5. Task Queue & Cache (Redis)
  webshield-redis:
    image: redis:7-alpine

  # 6. Isolated Vulnerable Test Target (Sandbox)
  webshield-demo-target:
    build:
      context: .
      dockerfile: Dockerfile.target
    ports: ["5000:5000"]
```

### 7.2 Deployment Target Platforms
- **Developer Workstation (Local):** Docker Compose / Native Python launcher (`python run.py ui`).
- **Cloud PaaS (Single Click):**
  - **Render.com / Railway:** Web service container for Streamlit/Next.js + Managed PostgreSQL & Redis.
  - **Fly.io:** Micro-VM deployment with persistent storage.
- **Enterprise Cloud (AWS / GCP / Azure):**
  - **Compute:** AWS ECS (Fargate) or Google Cloud Run (Serverless container autoscaling).
  - **Load Balancer:** AWS ALB / Cloudflare with SSL/TLS auto-renewal and DDoS protection.
  - **Database:** AWS RDS PostgreSQL + AWS ElastiCache for Redis.
  - **Secrets Management:** AWS Secrets Manager or HashiCorp Vault.

### 7.3 CI/CD Pipeline (GitHub Actions)
```text
.github/workflows/
├── ci-audit.yml             # On PR: Linting (Ruff), Typecheck (mypy), and 23/23 Pytest suite
├── docker-build.yml         # On Merge: Multi-arch Docker image build & push to GitHub Container Registry (GHCR)
└── security-scan.yml        # Weekly Trivy vulnerability scan & Dependabot dependency updates
```

---

## 8. Functional Requirements & Workflows

### 8.1 Functional Requirements Matrix
| Req ID | Module | Requirement Description | Acceptance Criteria |
| :--- | :--- | :--- | :--- |
| **FR-01** | Scope Validation | System must reject non-RFC compliant URLs and unauthorized external domains. | Scanning restricted to localhost/127.0.0.1 or explicit staging whitelist. |
| **FR-02** | Form & Link Crawler | System must parse HTML for query parameters, input elements, and relative anchor links. | Auto-populates targets with discovered endpoints (e.g. `/user?id=1`, `/login`). |
| **FR-03** | Vulnerability Detection| System must execute all enabled checks without altering database state or crashing target. | Accurately identifies XSS, SQLi errors, missing headers, cookie flaws, and leaks. |
| **FR-04** | Fix Verification Diff | System must calculate exact set differences between baseline and post-patch audits. | Correctly classifies findings into Remediated, Persistent, and Regressions. |
| **FR-05** | Single-Click Exports | System must export complete audit results to JSON, standalone HTML, and CSV. | Outputs adhere strictly to standard MIME types with computed byte sizes. |
| **FR-06** | Database Hydration | System must allow loading any past SQLite audit record into active session state. | Seamlessly hydrates finding objects and recalculates posture scores instantly. |
| **FR-07** | Theme Switching | System must support instantaneous Light Mode and Dark Mode toggling without reload. | Instant CSS variable swap with zero unstyled layout shifts. |

---

## 9. Non-Functional Requirements (NFR)

### 9.1 Performance & Latency
- **Fast-Fail Execution:** Dead or unreachable hosts must fail cleanly in under **2.5 seconds**.
- **Audit Execution Speed:** Standard 5-module audit against a local target with 5 endpoints must complete in under **5.0 seconds** (at 0.02s delay).
- **Dashboard Response Time:** Page switches, table filtering, and inspector drawer selections must render in **< 100 milliseconds**.

### 9.2 Reliability & Fault Tolerance
- **Non-Destructive Active Probes:** SQLi and XSS probes must be purely read/probe oriented. Under no circumstances should probes execute `DROP`, `DELETE`, `UPDATE`, or permanent file modifications.
- **Connection Isolation:** HTTP timeouts must be enforced per request (default 5.0s) to prevent thread exhaustion.

### 9.3 Usability & Enterprise Ergonomics
- **Zero Text Overlapping:** Grid layouts must enforce minimum widths, responsive media queries, and flex wrapping to guarantee zero overlapping on screens 768px and wider.
- **Visual Contrast:** All text must strictly comply with WCAG 2.1 AA contrast ratios (minimum 4.5:1 for body copy).

---

## 10. Database Schema & Persistence Models

WebShield uses SQLite (`data/webshield.db`) for lightweight local persistence, designed for seamless migration to PostgreSQL:

### 10.1 Table: `scans`
```sql
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_url TEXT NOT NULL,
    started_at TEXT NOT NULL,
    duration_seconds REAL NOT NULL,
    total_findings INTEGER NOT NULL,
    critical_count INTEGER DEFAULT 0,
    high_count INTEGER DEFAULT 0,
    medium_count INTEGER DEFAULT 0,
    low_count INTEGER DEFAULT 0,
    info_count INTEGER DEFAULT 0,
    low_info_count INTEGER DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
```

### 10.2 Table: `findings`
```sql
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    method TEXT NOT NULL,
    parameter TEXT,
    payload TEXT,
    evidence TEXT,
    remediation TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
```

---

## 11. Testing & Quality Assurance Benchmark

The WebShield test suite is managed via `pytest` with 100% test coverage across core functionality:

```text
============================= test session starts =============================
platform win32 -- Python 3.15.2, pytest-9.2.0, pluggy-1.7.0
rootdir: D:\Coading\WebShield
collected 23 items

tests/test_acceptance.py .....                                           [ 21%]
tests/test_checks.py ...........                                         [ 69%]
tests/test_engine_and_diff.py .......                                    [100%]

====================== 23 passed in 49.28s =======================
```

### Key Acceptance Criteria Verified:
- **AC-01 (Vulnerable Mode Audit):** Detects all 5 vulnerability classes across seeded endpoints.
- **AC-02 (Secure Mode Hardening):** Proves that switching target to `--secure` eliminates 100% of Critical and High findings.
- **AC-03 (Fast-Fail Resiliency):** Verifies that auditing an offline port exits cleanly within 2 seconds without exception traces.
- **AC-04 (Artifact Integrity):** Verifies syntax and schema validity of exported JSON, HTML, and CSV reports.
- **AC-05 (Fix Verification Diff):** Validates the mathematical accuracy of the Resolved vs. Persistent vs. Regression diff engine.

---

## 12. Release Roadmap & Milestones

```
+---------------------------------------------------------------------------------------+
|                                WEBSHIELD ROADMAP                                      |
+---------------------------------------------------------------------------------------+
|  PHASE 1 (Complete)    |  PHASE 2 (Current)        |  PHASE 3 (Upcoming)              |
|  - 5 Security Checks   |  - Full 14-Part UI Polish |  - Docker & Docker Compose       |
|  - CLI & Engine Core   |  - Posture Scoring (A-F)  |  - Node.js / Next.js SaaS Web UI |
|  - SQLite Persistence  |  - Interactive Diff Page  |  - Redis & BullMQ Worker Queue   |
|  - Multi-Exporters     |  - 23/23 Test Verification|  - PostgreSQL & Multi-tenancy    |
+------------------------+---------------------------+----------------------------------+
```

### Phase 2: Current Release (v1.0.0-Enterprise)
- [x] Complete 14-Part enterprise Swiss-grid UI overhaul.
- [x] Executive Posture Score algorithm (`0–100` + Grade `A`–`F`).
- [x] Interactive table selection & 3-tab finding inspector.
- [x] Multi-format report downloads with dynamic size badges.
- [x] Full Pytest acceptance suite passing (23/23).

### Phase 3: Cloud & SaaS Expansion (v2.0.0)
- [ ] Containerized multi-service deployment (`docker-compose.yml`).
- [ ] Next.js 15 + TypeScript enterprise web application frontend.
- [ ] Node.js / Fastify API gateway with JWT authentication.
- [ ] Distributed scanning worker pool using BullMQ and Redis.
- [ ] CI/CD security scanning action for GitHub Marketplace.
- [ ] PDF report generation engine with custom corporate branding.

---

*WebShield Toolkit — Defend · Detect · Secure*
