"""
WebShield — Global Settings
All constants centralized here. Never hardcode elsewhere.
"""
import os
import sys

# ============ PROJECT PATHS ============
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load_local_env() -> None:
    """Load key=value pairs from .env into os.environ (skipped under pytest)."""
    if "pytest" in sys.modules or os.environ.get("PYTEST_CURRENT_TEST"):
        return
    env_path = os.path.join(PROJECT_ROOT, ".env")
    if not os.path.isfile(env_path):
        return
    try:
        with open(env_path, "r", encoding="utf-8") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                if key:
                    os.environ.setdefault(key, val)
    except OSError:
        pass


_load_local_env()

DATA_DIR = os.environ.get("WEBSHIELD_DATA_DIR", os.path.join(PROJECT_ROOT, "data"))
REPORTS_DIR = os.path.join(PROJECT_ROOT, "reports")
DB_PATH = os.environ.get("WEBSHIELD_DB_PATH", os.path.join(DATA_DIR, "webshield.db"))

def get_database_url() -> str:
    """Return PostgreSQL DATABASE_URL (Supabase/Railway/Render) or fallback to local SQLite."""
    raw = os.environ.get("DATABASE_URL", "").strip()
    if raw:
        if raw.startswith("postgres://"):
            raw = raw.replace("postgres://", "postgresql://", 1)
        return raw
    return f"sqlite:///{DB_PATH}"

DATABASE_URL = get_database_url()

# ============ HTTP CLIENT ============
TIMEOUT = 6.0
DELAY = 0.05
MAX_REQUESTS = 500
MAX_REDIRECTS = 5
USER_AGENT = "Mozilla/5.0 (compatible; WebShield-Scanner/3.0; +https://webshield.local)"

# ============ TARGET ============
DEFAULT_URL = "http://127.0.0.1:5000"
LOCALHOST_PATTERNS = ["127.0.0.1", "localhost", "0.0.0.0", "::1"]

# ============ SEVERITY ============
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]

SEVERITY_COLORS = {
    "Critical": "#F43F5E",
    "High": "#FB923C",
    "Medium": "#FACC15",
    "Low": "#38BDF8",
    "Info": "#A78BFA",
}

# ============ CHECK CATEGORIES ============
CATEGORIES = [
    "Headers", "Cookies", "XSS", "SQLi", "InfoDisclosure",
    "CSRF", "OpenRedirect", "CORS", "SSL_TLS", "LFI", "SSRF", "DNSRecon",
]

# Ensure directories exist
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)
