"""
WebShield API — AI-Powered Remediation Route (Google Gemini + Stack-Aware Fallback)
"""
import os
from typing import Dict, Any

import httpx
from fastapi import APIRouter, Depends
from pydantic import BaseModel

from backend.core.security import get_current_user

router = APIRouter(prefix="/api/ai", tags=["AI Remediation"])


class AIFixRequest(BaseModel):
    finding: Dict[str, Any]
    tech_stack: str = "Flask"


def _fallback_patch(finding: Dict[str, Any], tech_stack: str) -> Dict[str, str]:
    category = (finding.get("category") or "General").lower()
    title = finding.get("title") or "Security Issue"
    stack = tech_stack.strip() or "Flask"
    stack_low = stack.lower()

    if "xss" in category:
        if "express" in stack_low:
            code = "const escapeHtml = require('escape-html');\napp.get('/search', (req, res) => {\n  const q = escapeHtml(req.query.q || '');\n  res.send(`<p>Results for ${q}</p>`);\n});"
        elif "fastapi" in stack_low:
            code = "import html\nfrom fastapi.responses import HTMLResponse\n\n@app.get('/search')\ndef search(q: str = ''):\n    return HTMLResponse(f'<p>Results for {html.escape(q)}</p>')"
        else:
            code = "from markupsafe import escape\n\n@app.route('/search')\ndef search():\n    q = escape(request.args.get('q', ''))\n    return f'<p>Results for {q}</p>'"
        expl = f"{title} occurs when untrusted user input is reflected into HTML without contextual escaping. Always escape dynamic values and enforce a strict Content-Security-Policy."
    elif "sqli" in category:
        if "express" in stack_low:
            code = "const [rows] = await db.execute('SELECT id, username FROM users WHERE id = ?', [req.query.id]);"
        else:
            code = "# Use parameterized queries instead of string formatting\ncursor.execute('SELECT id, username FROM users WHERE id = ?', (user_id,))"
        expl = f"{title} allows attackers to manipulate SQL query structure. Replace string concatenation with parameterized prepared statements."
    elif "cookie" in category:
        if "express" in stack_low:
            code = "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'Lax' });"
        else:
            code = "response.set_cookie('session', value=token, httponly=True, secure=True, samesite='Lax')"
        expl = f"{title} exposes session cookies to client-side scripts or CSRF. Set HttpOnly, Secure, and SameSite=Lax."
    elif "csrf" in category:
        code = "# Enable CSRF protection middleware\nfrom flask_wtf.csrf import CSRFProtect\ncsrf = CSRFProtect(app)"
        expl = f"{title} lets third-party sites forge state-changing requests. Validate an unpredictable anti-CSRF token on every POST/PUT/DELETE route."
    elif "cors" in category:
        code = "# Restrict CORS to explicit trusted origins\nCORS(app, origins=['https://app.yourdomain.com'], supports_credentials=True)"
        expl = f"{title} allows untrusted origins to read sensitive API responses. Replace wildcard/reflected origins with an explicit allowlist."
    elif "redirect" in category:
        code = "from urllib.parse import urlparse\n\nnext_url = request.args.get('next', '/')\nif urlparse(next_url).netloc:\n    next_url = '/'  # Reject external hosts\nreturn redirect(next_url)"
        expl = f"{title} lets attackers bounce users to phishing domains. Validate redirect targets against relative paths or an explicit domain allowlist."
    else:
        if "fastapi" in stack_low:
            code = "@app.middleware('http')\nasync def security_headers(request, call_next):\n    res = await call_next(request)\n    res.headers['Content-Security-Policy'] = \"default-src 'self'\"\n    res.headers['X-Frame-Options'] = 'DENY'\n    res.headers['X-Content-Type-Options'] = 'nosniff'\n    return res"
        else:
            code = "@app.after_request\ndef add_security_headers(response):\n    response.headers['Content-Security-Policy'] = \"default-src 'self'\"\n    response.headers['X-Frame-Options'] = 'DENY'\n    response.headers['X-Content-Type-Options'] = 'nosniff'\n    response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'\n    return response"
        expl = f"{title} weakens browser-side defense-in-depth on your {stack} application. Applying the middleware patch below enforces strict security headers on every response."

    return {
        "explanation": expl,
        "code_patch": code,
        "tech_stack": stack,
        "source": "builtin-advisor",
    }


class AIScanSummaryRequest(BaseModel):
    target_url: str
    score: int = 100
    grade: str = "A"
    counts: Dict[str, int] = {}
    findings: list[Dict[str, Any]] = []


@router.post("/scan-summary")
async def summarize_scan_with_ai(
    req: AIScanSummaryRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Provide mature AI executive triage: what to focus on first and exact next steps."""
    top_titles = [
        f"- [{f.get('severity', 'Info')}] {f.get('title', 'Issue')} ({f.get('endpoint', '/')})"
        for f in req.findings[:6]
    ]
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if api_key and req.findings:
        prompt = (
            f"You are a principal AppSec advisor.\n"
            f"Target: {req.target_url} | Score: {req.score}/100 (Grade {req.grade}) | Counts: {req.counts}\n"
            f"Top Findings:\n" + "\n".join(top_titles) + "\n\n"
            f"Provide a crisp, actionable response with:\n"
            f"1) Overall Risk Summary (1-2 sentences)\n"
            f"2) Fix First (which issue to prioritize first and why)\n"
            f"3) Next 3 Steps (numbered action plan)."
        )
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(url, json={"contents": [{"parts": [{"text": prompt}]}]})
                if resp.status_code == 200:
                    data = resp.json()
                    text = data.get("candidates", [{}])[0].get("content", {}).get("parts", [{}])[0].get("text", "").strip()
                    if text:
                        return {"summary": text, "source": "gemini-2.0-flash"}
        except Exception:
            pass

    if not req.findings:
        return {
            "summary": f"{req.target_url} scored {req.score}/100 (Grade {req.grade}) with 0 findings. Next step: verify with Crawl ON and query params, then export your PDF/HTML report.",
            "source": "builtin-advisor",
        }

    first = req.findings[0]
    summary = (
        f"Overall Risk: {req.target_url} scored {req.score}/100 (Grade {req.grade}) with {len(req.findings)} finding(s).\n"
        f"Fix First: [{first.get('severity', 'Medium')}] {first.get('title', 'Top issue')} on {first.get('endpoint', '/')}.\n"
        f"Next Steps: 1) Open Vulnerability Ledger and apply the AI code patch for '{first.get('title', 'this issue')}'. "
        f"2) Re-run Scan & Analyze. 3) Compare both scans in Fix Verification to confirm 0 regressions."
    )
    return {"summary": summary, "source": "builtin-advisor"}


class AIAskRequest(BaseModel):
    finding: Dict[str, Any]
    question: str


@router.post("/ask")
async def ask_ai_about_finding(
    req: AIAskRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Answer user questions about why a finding matters and how the fix keeps the app safe."""
    title = req.finding.get("title", "this vulnerability")
    category = req.finding.get("category", "General")
    endpoint = req.finding.get("endpoint", "/")
    question = req.question.strip() or "Why should I fix this and how does the fix keep my app safe?"

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if api_key:
        prompt = (
            f"You are a helpful application security mentor.\n"
            f"Finding: {title} (Category: {category}, Endpoint: {endpoint})\n"
            f"User Question: {question}\n"
            f"Answer clearly in 3-4 concise sentences."
        )
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(url, json={"contents": [{"parts": [{"text": prompt}]}]})
                if resp.status_code == 200:
                    data = resp.json()
                    text = data.get("candidates", [{}])[0].get("content", {}).get("parts", [{}])[0].get("text", "").strip()
                    if text:
                        return {"answer": text, "source": "gemini-2.0-flash"}
        except Exception:
            pass

    fallback = _smart_contextual_answer(req.finding, question)
    return {"answer": fallback, "source": "builtin-advisor"}


def _smart_contextual_answer(finding: Dict[str, Any], question: str) -> str:
    """Generate a specific, context-aware answer based on the user's question and finding."""
    title = finding.get("title", "this vulnerability")
    category = finding.get("category", "General")
    severity = finding.get("severity", "Medium")
    endpoint = finding.get("endpoint", "/")
    param = finding.get("parameter", "N/A")
    remediation = finding.get("remediation", "Apply input validation and security hardening.")
    q = question.lower()
    cat = category.lower()

    if any(w in q for w in ("kha", "kahan", "where", "lagana", "lagau", "add", "put", "place", "file", "page")):
        if "header" in cat or "csp" in title.lower() or "cors" in cat:
            return (
                f"Where to add the patch for '{title}':\n"
                f"• FastAPI: Add it as `@app.middleware('http')` or `CORSMiddleware` in your main entry file (e.g. `main.py` / `app.py`) right after `app = FastAPI()`.\n"
                f"• Flask: Add it inside `@app.after_request` in `app.py` (or `__init__.py`).\n"
                f"• Express/Node: Add it as `app.use((req, res, next) => ...)` in `server.js` / `app.js` BEFORE your routes.\n"
                f"• Nginx/Vercel/Netlify: Add `add_header` in `nginx.conf` or `headers` in `vercel.json` / `netlify.toml`."
            )
        if "cookie" in cat:
            return (
                f"Where to add the patch for '{title}':\n"
                f"Add `httponly=True, secure=True, samesite='Lax'` inside your **login / session-creation route** where `response.set_cookie(...)` (FastAPI/Flask) or `res.cookie(...)` (Express) is called."
            )
        if "xss" in cat:
            return (
                f"Where to add the patch for '{title}':\n"
                f"Add escaping in the **route/controller or HTML template** that renders `{endpoint}` (specifically where parameter `{param}` is inserted into HTML/JSX)."
            )
        if "sqli" in cat:
            return (
                f"Where to add the patch for '{title}':\n"
                f"Update the **database query function / repository** handling `{endpoint}` (parameter `{param}`), replacing f-strings/`+` with parameterized `?` / `:param` placeholders."
            )
        if "csrf" in cat:
            return (
                f"Where to add the patch for '{title}':\n"
                f"1) Backend: Enable CSRF middleware in your main `app.py` / `server.js`.\n"
                f"2) Frontend/HTML: Include the hidden `<input type='hidden' name='csrf_token' ...>` or `X-CSRF-Token` header inside the `<form>` on `{endpoint}`."
            )
        return (
            f"Where to add the patch for '{title}':\n"
            f"Apply `{remediation}` in the **backend route/middleware** serving `{endpoint}` (e.g. `main.py` / `app.py` / `server.js`)."
        )

    if any(w in q for w in ("explain", "simple", "simply", "attack", "kya hai", "nuksan", "meaning")):
        if "header" in cat or "csp" in title.lower():
            return (
                f"Simple Explanation: '{title}' on {endpoint} means the server is not telling the browser which scripts or frames are allowed. "
                f"Real Attack: If an attacker injects a script or embeds your site in an invisible iframe (clickjacking), the browser has no policy to block it."
            )
        if "xss" in cat:
            return (
                f"Simple Explanation: On {endpoint} (param: {param}), user input is reflected back into the HTML page without escaping. "
                f"Real Attack: An attacker can send a crafted link that runs JavaScript in a victim's browser to steal session cookies or tokens."
            )
        if "sqli" in cat:
            return (
                f"Simple Explanation: Parameter '{param}' on {endpoint} is passed into a database query unsafely. "
                f"Real Attack: An attacker can manipulate the SQL query to dump user tables or bypass login."
            )
        return (
            f"Simple Explanation: '{title}' ({severity} {category}) was detected on {endpoint}"
            f"{f' (param: {param})' if param and param != 'N/A' else ''}. "
            f"Real Attack: Attackers can probe this weakness to weaken browser/server defenses or extract sensitive behavior."
        )

    if any(w in q for w in ("next", "step", "verify", "kaise", "how to fix")):
        return (
            f"Next Steps for '{title}':\n"
            f"1) Apply Fix: {remediation}\n"
            f"2) Re-test: Run Scan & Analyze again on {endpoint}.\n"
            f"3) Confirm: Open Fix Verification and check that '{title}' moves to Resolved with 0 regressions."
        )

    if any(w in q for w in ("priority", "prioritize", "first", "urgent", "impact", "kab")):
        sev_low = severity.lower()
        if sev_low in ("critical", "high"):
            pts = "-20" if sev_low == "critical" else "-12"
            return (
                f"Priority: FIX FIRST ({severity}, {pts} posture pts). "
                f"'{title}' on {endpoint} poses a direct exploitation risk and should be patched before deploying."
            )
        if sev_low == "medium":
            return (
                f"Priority: MEDIUM (-5 posture pts). Fix '{title}' on {endpoint} after any Critical/High issues, ideally before production release."
            )
        return (
            f"Priority: LOW/INFO. '{title}' on {endpoint} is a hardening/awareness item — address it during routine security cleanup."
        )

    if any(w in q for w in ("why", "safe", "bachav", "protect")):
        return (
            f"Why Fix '{title}': Leaving {category} unpatched on {endpoint} allows automated scanners and attackers to exploit weak defaults. "
            f"How It Stays Safe: {remediation} — this enforces strict boundaries so untrusted inputs cannot bypass your policy."
        )

    return (
        f"Regarding '{title}' ({severity} {category} on {endpoint}): {remediation} "
        f"Once applied, re-scan and verify in Fix Verification."
    )


class AIAskRequest(BaseModel):
    finding: Dict[str, Any]
    question: str


@router.post("/ask")
async def ask_ai_about_finding(
    req: AIAskRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Answer user questions about why a finding matters and how the fix keeps the app safe."""
    title = req.finding.get("title", "this vulnerability")
    category = req.finding.get("category", "General")
    endpoint = req.finding.get("endpoint", "/")
    question = req.question.strip() or "Why should I fix this and how does the fix keep my app safe?"

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if api_key:
        prompt = (
            f"You are a helpful application security mentor.\n"
            f"Finding: {title} (Category: {category}, Endpoint: {endpoint})\n"
            f"User Question: {question}\n"
            f"Answer clearly in 3-4 concise sentences."
        )
        url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(url, json={"contents": [{"parts": [{"text": prompt}]}]})
                if resp.status_code == 200:
                    data = resp.json()
                    text = data.get("candidates", [{}])[0].get("content", {}).get("parts", [{}])[0].get("text", "").strip()
                    if text:
                        return {"answer": text, "source": "gemini-2.0-flash"}
        except Exception:
            pass

    fallback = _smart_contextual_answer(req.finding, question)
    return {"answer": fallback, "source": "builtin-advisor"}


def _smart_contextual_answer(finding: Dict[str, Any], question: str) -> str:
    """Generate a specific, context-aware answer based on the user's question and finding."""
    title = finding.get("title", "this vulnerability")
    category = finding.get("category", "General")
    severity = finding.get("severity", "Medium")
    endpoint = finding.get("endpoint", "/")
    param = finding.get("parameter", "N/A")
    remediation = finding.get("remediation", "Apply input validation and security hardening.")
    q = question.lower()
    cat = category.lower()

    if any(w in q for w in ("kha", "kahan", "where", "lagana", "lagau", "add", "put", "place", "file", "page")):
        if "header" in cat or "csp" in title.lower() or "cors" in cat:
            return (
                f"Where to add the patch for '{title}':\n"
                f"• FastAPI: Add it as `@app.middleware('http')` or `CORSMiddleware` in your main entry file (e.g. `main.py` / `app.py`) right after `app = FastAPI()`.\n"
                f"• Flask: Add it inside `@app.after_request` in `app.py` (or `__init__.py`).\n"
                f"• Express/Node: Add it as `app.use((req, res, next) => ...)` in `server.js` / `app.js` BEFORE your routes.\n"
                f"• Nginx/Vercel/Netlify: Add `add_header` in `nginx.conf` or `headers` in `vercel.json` / `netlify.toml`."
            )
        if "cookie" in cat:
            return (
                f"Where to add the patch for '{title}':\n"
                f"Add `httponly=True, secure=True, samesite='Lax'` inside your **login / session-creation route** where `response.set_cookie(...)` (FastAPI/Flask) or `res.cookie(...)` (Express) is called."
            )
        if "xss" in cat:
            return (
                f"Where to add the patch for '{title}':\n"
                f"Add escaping in the **route/controller or HTML template** that renders `{endpoint}` (specifically where parameter `{param}` is inserted into HTML/JSX)."
            )
        if "sqli" in cat:
            return (
                f"Where to add the patch for '{title}':\n"
                f"Update the **database query function / repository** handling `{endpoint}` (parameter `{param}`), replacing f-strings/`+` with parameterized `?` / `:param` placeholders."
            )
        if "csrf" in cat:
            return (
                f"Where to add the patch for '{title}':\n"
                f"1) Backend: Enable CSRF middleware in your main `app.py` / `server.js`.\n"
                f"2) Frontend/HTML: Include the hidden `<input type='hidden' name='csrf_token' ...>` or `X-CSRF-Token` header inside the `<form>` on `{endpoint}`."
            )
        return (
            f"Where to add the patch for '{title}':\n"
            f"Apply `{remediation}` in the **backend route/middleware** serving `{endpoint}` (e.g. `main.py` / `app.py` / `server.js`)."
        )

    if any(w in q for w in ("explain", "simple", "simply", "attack", "kya hai", "nuksan", "meaning")):
        if "header" in cat or "csp" in title.lower():
            return (
                f"Simple Explanation: '{title}' on {endpoint} means the server is not telling the browser which scripts or frames are allowed. "
                f"Real Attack: If an attacker injects a script or embeds your site in an invisible iframe (clickjacking), the browser has no policy to block it."
            )
        if "xss" in cat:
            return (
                f"Simple Explanation: On {endpoint} (param: {param}), user input is reflected back into the HTML page without escaping. "
                f"Real Attack: An attacker can send a crafted link that runs JavaScript in a victim's browser to steal session cookies or tokens."
            )
        if "sqli" in cat:
            return (
                f"Simple Explanation: Parameter '{param}' on {endpoint} is passed into a database query unsafely. "
                f"Real Attack: An attacker can manipulate the SQL query to dump user tables or bypass login."
            )
        return (
            f"Simple Explanation: '{title}' ({severity} {category}) was detected on {endpoint}"
            f"{f' (param: {param})' if param and param != 'N/A' else ''}. "
            f"Real Attack: Attackers can probe this weakness to weaken browser/server defenses or extract sensitive behavior."
        )

    if any(w in q for w in ("next", "step", "verify", "kaise", "how to fix")):
        return (
            f"Next Steps for '{title}':\n"
            f"1) Apply Fix: {remediation}\n"
            f"2) Re-test: Run Scan & Analyze again on {endpoint}.\n"
            f"3) Confirm: Open Fix Verification and check that '{title}' moves to Resolved with 0 regressions."
        )

    if any(w in q for w in ("priority", "prioritize", "first", "urgent", "impact", "kab")):
        sev_low = severity.lower()
        if sev_low in ("critical", "high"):
            pts = "-20" if sev_low == "critical" else "-12"
            return (
                f"Priority: FIX FIRST ({severity}, {pts} posture pts). "
                f"'{title}' on {endpoint} poses a direct exploitation risk and should be patched before deploying."
            )
        if sev_low == "medium":
            return (
                f"Priority: MEDIUM (-5 posture pts). Fix '{title}' on {endpoint} after any Critical/High issues, ideally before production release."
            )
        return (
            f"Priority: LOW/INFO. '{title}' on {endpoint} is a hardening/awareness item — address it during routine security cleanup."
        )

    if any(w in q for w in ("why", "safe", "bachav", "protect")):
        return (
            f"Why Fix '{title}': Leaving {category} unpatched on {endpoint} allows automated scanners and attackers to exploit weak defaults. "
            f"How It Stays Safe: {remediation} — this enforces strict boundaries so untrusted inputs cannot bypass your policy."
        )

    return (
        f"Regarding '{title}' ({severity} {category} on {endpoint}): {remediation} "
        f"Once applied, re-scan and verify in Fix Verification."
    )


@router.post("/fix")
async def generate_ai_fix(
    req: AIFixRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    """Explain a vulnerability and generate an exact code patch via Google Gemini (with fallback)."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return _fallback_patch(req.finding, req.tech_stack)

    prompt = (
        f"You are a senior application security engineer.\n"
        f"Explain this vulnerability concisely in 2-3 sentences and provide the exact defensive code patch in {req.tech_stack}.\n\n"
        f"Finding Title: {req.finding.get('title', 'Unknown')}\n"
        f"Category: {req.finding.get('category', 'General')}\n"
        f"Severity: {req.finding.get('severity', 'Medium')}\n"
        f"Endpoint: {req.finding.get('endpoint', '/')}\n"
        f"Parameter: {req.finding.get('parameter', 'N/A')}\n"
        f"Evidence: {req.finding.get('evidence', '')}\n\n"
        f"Format your response strictly as:\n"
        f"EXPLANATION: <2-3 sentences>\n"
        f"CODE:\n```python\n<patch code>\n```"
    )

    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                url,
                json={"contents": [{"parts": [{"text": prompt}]}]},
            )
            if resp.status_code != 200:
                return _fallback_patch(req.finding, req.tech_stack)

            data = resp.json()
            text = (
                data.get("candidates", [{}])[0]
                .get("content", {})
                .get("parts", [{}])[0]
                .get("text", "")
            )
            if not text:
                return _fallback_patch(req.finding, req.tech_stack)

            explanation = text
            code_patch = ""
            if "```" in text:
                parts = text.split("```")
                explanation = parts[0].replace("EXPLANATION:", "").replace("CODE:", "").strip()
                raw_code = parts[1]
                if "\n" in raw_code:
                    first_line, rest = raw_code.split("\n", 1)
                    if first_line.strip().isalpha():
                        raw_code = rest
                code_patch = raw_code.strip()

            return {
                "explanation": explanation,
                "code_patch": code_patch or _fallback_patch(req.finding, req.tech_stack)["code_patch"],
                "tech_stack": req.tech_stack,
                "source": "gemini",
            }
    except Exception:
        return _fallback_patch(req.finding, req.tech_stack)
