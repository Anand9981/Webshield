"""
WebShield — Centralized Payloads, Probes & Regexes
All vulnerability signatures live here.
"""
import re

# ============ XSS ============
XSS_CANARY = "webshield_xss_probe_9482"
XSS_TAG_PROBE = '<ws_test_tag>"\''
XSS_CONTEXT_CHARS = 100

# ============ SQLI PROBES ============
SQLI_PROBES = [
    "'",
    '"',
    "' OR '1'='1",
    "1' --",
]

# ============ SQLI DB ERROR SIGNATURES ============
SQLI_ERROR_PATTERNS = {
    "SQLite": [
        r"unrecognized token:",
        r"sqlite3\.OperationalError",
        r"SQLite\.Exception",
        r"System\.Data\.SQLite\.SQLiteException",
    ],
    "MySQL": [
        r"You have an error in your SQL syntax",
        r"Warning:\s*mysql_",
        r"MySQLSyntaxErrorException",
        r"check the manual that corresponds to your MySQL server",
    ],
    "PostgreSQL": [
        r"PostgreSQL\.*ERROR",
        r"PSQLException",
        r"unterminated quoted string at or near",
        r"Warning:\s*pg_",
    ],
    "MSSQL": [
        r"Unclosed quotation mark after the character string",
        r"Microsoft OLE DB Provider for SQL Server",
    ],
    "Oracle": [
        r"ORA-00933",
        r"ORA-01756",
    ],
}

SQLI_COMPILED = {
    db: [re.compile(p, re.IGNORECASE) for p in patterns]
    for db, patterns in SQLI_ERROR_PATTERNS.items()
}

# ============ INFO DISCLOSURE ============
STACK_TRACE_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\):", re.IGNORECASE),
    re.compile(r"Werkzeug.*Debugger", re.IGNORECASE),
    re.compile(r"Fatal error:", re.IGNORECASE),
    re.compile(r"Parse error:", re.IGNORECASE),
    re.compile(r"at Layer\.handle", re.IGNORECASE),
]

SECRET_COMMENT_PATTERNS = [
    re.compile(r"<!--\s*TODO", re.IGNORECASE),
    re.compile(r"API_KEY\s*=", re.IGNORECASE),
    re.compile(r"SECRET_KEY\s*=", re.IGNORECASE),
    re.compile(r"password\s*=", re.IGNORECASE),
    re.compile(r"DB_PASSWORD", re.IGNORECASE),
    re.compile(r"DEBUG_MODE", re.IGNORECASE),
]

SENSITIVE_PATHS = [
    {"path": "/.env", "severity": "Critical", "keywords": ["DB_PASSWORD", "SECRET_KEY", "API_KEY"]},
    {"path": "/.git/config", "severity": "Critical", "keywords": ["[core]", "repositoryformatversion"]},
    {"path": "/robots.txt", "severity": "Info", "keywords": ["Disallow", "User-agent"]},
    {"path": "/sitemap.xml", "severity": "Info", "keywords": ["<urlset", "<loc>"]},
    {"path": "/backup.zip", "severity": "High", "keywords": ["PK"]},
    {"path": "/config.json", "severity": "High", "keywords": ["password", "secret"]},
    {"path": "/debug", "severity": "High", "keywords": ["debug", "traceback"]},
    {"path": "/api/docs", "severity": "Info", "keywords": ["swagger", "openapi"]},
]

# ============ SECURITY HEADERS ============
SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "severity": "Medium",
        "remediation": "Add: Content-Security-Policy: default-src 'self'",
    },
    "X-Frame-Options": {
        "severity": "Medium",
        "remediation": "Add: X-Frame-Options: DENY",
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "remediation": "Add: X-Content-Type-Options: nosniff",
    },
    "Strict-Transport-Security": {
        "severity": "Low",
        "remediation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "Referrer-Policy": {
        "severity": "Info",
        "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "severity": "Info",
        "remediation": "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
    },
}

# ============ BANNER PATTERNS ============
VERBOSE_SERVER_KEYWORDS = ["Werkzeug", "Python", "Apache", "nginx/", "PHP"]

# ============ CSRF ============
CSRF_TOKEN_NAMES = {
    "csrf_token", "_token", "authenticity_token",
    "__requestverificationtoken", "xsrf-token", "csrfmiddlewaretoken", "_csrf",
}
CSRF_TOKEN_FIELDS = [
    "csrf_token", "_token", "authenticity_token",
    "__RequestVerificationToken", "XSRF-TOKEN", "csrfmiddlewaretoken", "_csrf",
]

# ============ OPEN REDIRECT ============
REDIRECT_PARAM_NAMES = {
    "next", "url", "redirect", "return_to", "continue",
    "dest", "target", "r", "u", "goto", "return",
}
OPEN_REDIRECT_PARAMS = [
    "next", "url", "redirect", "return_to", "continue",
    "dest", "target", "r", "u", "goto", "return",
]
REDIRECT_CANARY = "https://webshield-canary.example.com/test"
OPEN_REDIRECT_CANARY = REDIRECT_CANARY
REDIRECT_CANARY_HOST = "webshield-canary.example.com"

# ============ CORS ============
CORS_TEST_ORIGIN = "https://webshield-evil-test.local"
CORS_EVIL_ORIGIN = "https://webshield-evil-test.local"


