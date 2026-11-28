"""
WebShield — Passive Technology Stack Fingerprinting Engine
Identifies web servers, programming languages, application frameworks, databases, and CDNs.
"""
from typing import Dict, Any, Optional
from bs4 import BeautifulSoup
import re


def detect_tech_stack(base_url: str, client) -> Dict[str, Any]:
    """
    Passively inspects target HTTP headers, cookies, and HTML markers to determine tech stack.
    """
    signals = {
        "server": {"name": "Unknown", "version": "", "confidence": "Low"},
        "language": {"name": "Unknown", "confidence": "Low"},
        "framework": {"name": "Unknown", "confidence": "Low"},
        "database": {"name": "Unknown", "confidence": "Low"},
        "cdn": {"name": "None detected", "confidence": "Low"},
        "waf": {"name": "None detected", "confidence": "Low"},
    }

    resp = client.get("/")
    if not resp:
        return signals

    headers = {k.lower(): v for k, v in resp.headers.items()}
    body = resp.text or ""
    cookies = {k.lower(): v for k, v in getattr(resp, "cookies", {}).items()}

    # 1. Server Header
    server_hdr = headers.get("server", "")
    if server_hdr:
        signals["server"]["name"] = server_hdr.split("/")[0]
        signals["server"]["version"] = server_hdr
        signals["server"]["confidence"] = "High"

    # 2. X-Powered-By
    powered_by = headers.get("x-powered-by", "")

    # 3. Language & Framework Detection
    # Python / Flask / Django / FastAPI
    if "werkzeug" in server_hdr.lower() or "flask" in powered_by.lower() or "python" in server_hdr.lower():
        signals["language"] = {"name": "Python", "confidence": "High"}
        signals["framework"] = {"name": "Flask", "confidence": "High"}
    elif "django" in body.lower() or "csrftoken" in cookies:
        signals["language"] = {"name": "Python", "confidence": "High"}
        signals["framework"] = {"name": "Django", "confidence": "High"}
    elif "fastapi" in body.lower() or "uvicorn" in server_hdr.lower():
        signals["language"] = {"name": "Python", "confidence": "High"}
        signals["framework"] = {"name": "FastAPI", "confidence": "High"}

    # Node.js / Express / Next.js
    elif "express" in powered_by.lower() or "connect.sid" in cookies:
        signals["language"] = {"name": "Node.js", "confidence": "High"}
        signals["framework"] = {"name": "Express", "confidence": "High"}
    elif "next.js" in powered_by.lower() or "/_next/" in body:
        signals["language"] = {"name": "Node.js / React", "confidence": "High"}
        signals["framework"] = {"name": "Next.js", "confidence": "High"}

    # PHP / Laravel / WordPress
    elif "php" in powered_by.lower() or "phpsessid" in cookies:
        signals["language"] = {"name": "PHP", "confidence": "High"}
        if "laravel" in cookies or "laravel_session" in cookies:
            signals["framework"] = {"name": "Laravel", "confidence": "High"}
        elif "wp-content" in body or "wordpress" in body.lower():
            signals["framework"] = {"name": "WordPress", "confidence": "High"}
        else:
            signals["framework"] = {"name": "PHP Custom", "confidence": "Medium"}

    # Ruby on Rails
    elif "phusion passenger" in server_hdr.lower() or "_rails_session" in cookies:
        signals["language"] = {"name": "Ruby", "confidence": "High"}
        signals["framework"] = {"name": "Ruby on Rails", "confidence": "High"}

    # Java / Spring / ASP.NET
    elif "jsessionid" in cookies or "apache-coyote" in server_hdr.lower():
        signals["language"] = {"name": "Java", "confidence": "High"}
        signals["framework"] = {"name": "Spring / Tomcat", "confidence": "Medium"}
    elif "x-aspnet-version" in headers or "asp.net" in powered_by.lower():
        signals["language"] = {"name": ".NET / C#", "confidence": "High"}
        signals["framework"] = {"name": "ASP.NET", "confidence": "High"}

    # 4. Meta Generator Tag
    soup = BeautifulSoup(body, "html.parser")
    gen_tag = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.I)})
    if gen_tag and gen_tag.get("content"):
        gen_content = gen_tag["content"]
        if signals["framework"]["name"] == "Unknown":
            signals["framework"] = {"name": gen_content, "confidence": "High"}

    # 5. Database Hints
    if "sqlite" in body.lower():
        signals["database"] = {"name": "SQLite", "confidence": "Medium"}
    elif "mysql" in body.lower():
        signals["database"] = {"name": "MySQL", "confidence": "Medium"}
    elif "postgres" in body.lower() or "postgresql" in body.lower():
        signals["database"] = {"name": "PostgreSQL", "confidence": "Medium"}

    # 6. CDN / WAF Detection
    if "cf-ray" in headers or "cloudflare" in server_hdr.lower():
        signals["cdn"] = {"name": "Cloudflare", "confidence": "High"}
        signals["waf"] = {"name": "Cloudflare WAF", "confidence": "Medium"}
    elif "x-amz-cf-id" in headers or "cloudfront" in server_hdr.lower():
        signals["cdn"] = {"name": "Amazon CloudFront", "confidence": "High"}
    elif "x-akamai-transformed" in headers:
        signals["cdn"] = {"name": "Akamai", "confidence": "High"}

    return signals
