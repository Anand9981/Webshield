# 🛡️ WebShield Toolkit — Product Requirements Document (PRD) v3.0

**Project Name:** WebShield Security Audit & Vulnerability Assessment Platform  
**Document Version:** 3.0 (React/Modern Frontend + 8 Analyzers + 10-Day Upgrade)  
**Author:** WebShield Engineering Team  
**Prepared By:** Parmanand Sahu  
**Status:** Active / Build Ready  
**Last Updated:** November 2026  

---

## 📑 Table of Contents
1. Executive Summary & Product Vision
2. Current System Status & Baseline Architecture
3. Phase 3 Upgrade Scope — 10-Day Functionality Expansion
4. New Analyzers (5 → 8 Modules: CSRF, Open Redirect, CORS)
5. Authenticated Scanning & IDOR Engine
6. API & OpenAPI/Swagger Auditing + JWT Inspector
7. CI/CD Quality Gate (`--fail-on`) & Custom YAML Rule Engine
8. Tech Fingerprinting & Attack Surface Mapper
9. Frontend Migration: Streamlit → React/HTML/CSS/JS
10. New Frontend Design System & 20-Part Console
11. New Backend API Layer (FastAPI Gateway + WebSocket)
12. Complete Technology Stack & Guardrails
13. 10-Day Phased Build Timeline

---

## 1. Executive Summary & What's New in v3.0

| Area | v2.0 (Baseline) | v3.0 (Target) |
| :--- | :--- | :--- |
| **Analyzers** | 5 (`Headers`, `Cookies`, `XSS`, `SQLi`, `InfoDisclosure`) | **8** (`+CSRF`, `+OpenRedirect`, `+CORS`) |
| **Auth** | Manual `--cookie` only | **Auto-login + IDOR differential engine** |
| **API Support** | None | **OpenAPI/Swagger ingestion + JSON fuzzer + JWT inspector** |
| **CI/CD** | None | **`--fail-on` exit gate + YAML custom rules (`rules/*.yaml`)** |
| **Recon** | Basic crawler | **Tech fingerprint + attack surface map + JS endpoint extractor** |
| **Frontend** | Streamlit / Basic SPA | **20-Part Enterprise Console (Swiss-Grid + WebSocket Live Progress)** |
| **Backend API** | Single-file FastAPI / CLI | **Modular FastAPI Gateway (`backend/api/`) + CLI** |
| **Test Suite** | 23 tests | **60+ tests (unit + integration + E2E)** |
| **Deployment** | Local Python | **Docker + Render/Railway + GitHub Actions CI** |

---

## 2. Phase 3 Upgrade Scope — 10-Day Phased Build Plan

| # | Feature | Target Modules | Days | Priority |
| :--- | :--- | :--- | :--- | :---: |
| **U1** | 3 New Analyzers (`CSRF`, `OpenRedirect`, `CORS`) + Demo Endpoints | `backend/checks/`, `vulnerable_test_app.py` | Day 1–2 | P0 |
| **U2** | Auth Engine + IDOR Differential Check (`SEC-IDOR`) | `backend/core/auth.py`, `backend/checks/idor_check.py` | Day 3–4 | P0 |
| **U3** | OpenAPI/Swagger Ingestion + JSON Fuzzer + JWT Inspector | `backend/core/api_parser.py`, `backend/core/jwt_analyzer.py` | Day 5–6 | P1 |
| **U4** | Tech Fingerprinting + Attack Surface Map + JS Endpoint Extractor | `backend/core/fingerprint.py`, `backend/core/surface_mapper.py` | Day 7 | P1 |
| **U5** | YAML Custom Rules (`rules/*.yaml`) + `--fail-on` CI Gate | `backend/core/yaml_rules.py`, `backend/scanner.py` | Day 8 | P1 |
| **U6–U7** | Modular FastAPI Gateway (REST + WebSocket) + 20-Part Frontend | `backend/api/`, `frontend/` | Day 9–10 | P0 |

---

## 3. New Analyzers Specification (5 → 8)

1. **`SEC-CSRF` (`CSRFCheck`):**
   - Crawls POST forms, checks for anti-CSRF hidden tokens (`csrf_token`, `_token`, `authenticity_token`, `__RequestVerificationToken`, `XSRF-TOKEN`).
   - Audits `SameSite=None` without `Secure` (Medium) and `SameSite=Lax` on state-changing POST (Low).
2. **`SEC-RDR` (`OpenRedirectCheck`):**
   - Tests parameters (`next`, `url`, `redirect`, `return_to`, `continue`, `dest`, `target`, `r`, `u`) with canary `https://webshield-canary.example.com/test` and `allow_redirects=False`.
   - Flags HTTP 301/302/303/307/308 `Location` header or `<meta http-equiv="refresh">` pointing to canary domain (**High**).
3. **`SEC-CORS` (`CORSCheck`):**
   - Sends `Origin: https://webshield-evil-test.local` and `OPTIONS` preflight checks.
   - Flags `ACAO: *` + `ACAC: true` (**Critical**), verbatim Origin reflection (**High**), `Origin: null` accepted (**High**), and `ACAO: *` on authenticated endpoints (**Medium**).

---

## 4. Auth, IDOR, OpenAPI, JWT, YAML Rules & Recon

- **Auth & IDOR (`auth.py`):** `AuthProfile` & `IDORProfile` with `auto_login()` (CSRF-aware), multi-user cookie capture, body hash & sensitive marker comparison for horizontal/vertical IDOR.
- **OpenAPI & JWT (`api_parser.py`, `jwt_analyzer.py`):** Auto-probes `/openapi.json`, `/swagger.json`, `/v3/api-docs`, fuzzes path/query/JSON body params, inspects JWTs for `alg: none` (**Critical**), missing `exp`, sensitive claims, and weak algorithms.
- **CI/CD & YAML Rules (`yaml_rules.py`):** `--fail-on <severity>` exit code gate (`1` if findings >= threshold); custom `.yaml` rules supporting `body_regex`, `header_present`, `status_code`, `json_path`, `time_delay`.
- **Recon (`fingerprint.py`, `surface_mapper.py`):** Server/framework/DB detection + route/method/param mapping + JS `fetch`/`axios`/`XHR` endpoint extraction.

---

## 5. FastAPI Gateway (`backend/api/`) & 20-Part Frontend

- **API Endpoints:** `POST /api/scan`, `GET /api/scan/{id}`, `GET /api/scans`, `DELETE /api/scan/{id}`, `GET /api/scan/{id}/findings`, `GET /api/scan/{id}/export/{format}`, `GET /api/scan/{id}/diff/{compare_id}`, `WS /ws/scan/{id}`, `GET /api/fingerprint`, `GET /api/surface`, `GET /api/rules`, `GET /api/health`.
- **Design System:** Swiss Grid Light (`#FAF9F6`, `#FFFFFF`, `#1B4332`, `#2D6A4F`, `#52B788`) & Dark (`#080C0A`, `#111815`, `#16201C`, `#52B788`) with `Plus Jakarta Sans`, `Inter`, `JetBrains Mono`.
