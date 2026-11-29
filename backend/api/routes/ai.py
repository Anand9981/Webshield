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
        expl = finding.get("remediation") or f"Harden your {stack} response headers and remove verbose server banners."

    return {
        "explanation": expl,
        "code_patch": code,
        "tech_stack": stack,
        "source": "builtin-advisor",
    }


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
