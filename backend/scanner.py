"""
WebShield — Main CLI Entry Point
Run: python backend/scanner.py --url http://127.0.0.1:5000 --crawl
"""
import sys
import os
import argparse

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.config.settings import DEFAULT_URL
from backend.core.models import ScanConfig
from backend.core.auth import AuthProfile, IDORProfile
from backend.core.validator import (
    validate_url, parse_params, enforce_safety, ValidationError
)
from backend.core.engine import run_scan
from backend.core.database import save_scan, list_scans
from backend.reporting.cli_reporter import (
    print_banner, print_progress, print_summary, print_diff
)
try:
    from backend.reporting.json_reporter import save_json, load_report, compare_reports
    from backend.reporting.html_reporter import save_html
    from backend.reporting.csv_reporter import save_csv
except ImportError:
    save_json = None
    load_report = None
    compare_reports = None
    save_html = None
    save_csv = None


def main():
    parser = argparse.ArgumentParser(
        description="WebShield Toolkit — Authorized Web Vulnerability Scanner"
    )
    parser.add_argument("--url", default=DEFAULT_URL, help=f"Target URL (default: {DEFAULT_URL})")
    parser.add_argument("--params", default="", help="Comma-separated params: q=test,id=1")
    parser.add_argument("--method", default="GET", choices=["GET", "POST"], help="HTTP method")
    parser.add_argument("--cookie", default=None, help="Session cookie string")
    parser.add_argument("--delay", type=float, default=0.1, help="Delay between requests (s)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Request timeout (s)")
    parser.add_argument("--crawl", action="store_true", help="Auto-discover forms & links")
    parser.add_argument("--insecure", action="store_true", help="Skip SSL verification")
    parser.add_argument("--allow-remote", action="store_true", help="Allow non-localhost targets")
    parser.add_argument("--output", default="report", help="Output filename prefix")
    parser.add_argument("--fix-check", default=None, help="Compare against previous JSON report")
    parser.add_argument("--no-save", action="store_true", help="Don't save to SQLite")
    parser.add_argument("--checks", default=None, help="Comma-separated checks to run (default: all 8)")
    parser.add_argument("--csrf", action=argparse.BooleanOptionalAction, default=True, help="Enable CSRF checks (default: True)")
    parser.add_argument("--redirect", action=argparse.BooleanOptionalAction, default=True, help="Enable Open Redirect checks (default: True)")
    parser.add_argument("--cors", action=argparse.BooleanOptionalAction, default=True, help="Enable CORS checks (default: True)")

    # ===== Auth & IDOR flags =====
    parser.add_argument("--login-url", default=None, help="Target login endpoint URL")
    parser.add_argument("--username-field", default="username", help="Login form username field name")
    parser.add_argument("--password-field", default="password", help="Login form password field name")
    parser.add_argument("--username", default="", help="Authentication username")
    parser.add_argument("--password", default="", help="Authentication password")
    parser.add_argument("--success-indicator", default="", help="String in body verifying successful login")
    parser.add_argument("--csrf-token-field", default=None, help="CSRF token field name on login form")
    parser.add_argument("--idor-user-a", default=None, help="IDOR User A credentials (format: user:pass)")
    parser.add_argument("--idor-user-b", default=None, help="IDOR User B credentials (format: user:pass)")
    parser.add_argument("--idor-endpoints", default=None, help="Comma-separated endpoints to test for IDOR")

    # ===== OpenAPI & JWT flags =====
    parser.add_argument("--openapi", default=None, help="Path or URL to OpenAPI/Swagger specification JSON")
    parser.add_argument("--api-auto-detect", action="store_true", help="Auto-probe for OpenAPI/Swagger documentation")
    parser.add_argument("--jwt-scan", action=argparse.BooleanOptionalAction, default=True, help="Enable JWT security inspection (default: True)")

    # ===== Custom Rules & CI Gate flags =====
    parser.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "info"], default=None, type=str.lower, help="CI/CD Quality Gate: fail with exit code 1 if findings meet or exceed severity threshold")
    parser.add_argument("--rules-dir", default="rules", help="Directory containing custom YAML security rules")

    args = parser.parse_args()

    # ===== Ethical banner =====
    print_banner()

    # ===== Validate URL =====
    try:
        url = validate_url(args.url)
        enforce_safety(url, allow_remote=args.allow_remote)
    except ValidationError as e:
        print(f"\n[ERROR] {e}")
        sys.exit(1)

    # ===== Determine active checks =====
    if args.checks:
        checks_enabled = [c.strip() for c in args.checks.split(",") if c.strip()]
    else:
        checks_enabled = ["Headers", "Cookies", "XSS", "SQLi", "InfoDisclosure"]
        if args.csrf:
            checks_enabled.append("CSRF")
        if args.redirect:
            checks_enabled.append("OpenRedirect")
        if args.cors:
            checks_enabled.append("CORS")

    # ===== Build Auth / IDOR Profiles =====
    auth_profile = None
    if args.login_url and args.username:
        auth_profile = AuthProfile(
            login_url=args.login_url,
            username_field=args.username_field,
            password_field=args.password_field,
            username=args.username,
            password=args.password,
            success_indicator=args.success_indicator,
            csrf_token_field=args.csrf_token_field,
        )

    idor_profile = None
    if args.idor_user_a and args.idor_user_b:
        def _parse_u(cred_str):
            parts = cred_str.split(":", 1)
            u = parts[0]
            p = parts[1] if len(parts) > 1 else ""
            login = args.login_url or (url.rstrip("/") + "/api/login")
            return AuthProfile(
                login_url=login,
                username_field=args.username_field,
                password_field=args.password_field,
                username=u,
                password=p,
                success_indicator=args.success_indicator or u,
                csrf_token_field=args.csrf_token_field,
            )

        eps = [e.strip() for e in args.idor_endpoints.split(",") if e.strip()] if args.idor_endpoints else []
        idor_profile = IDORProfile(
            user_a=_parse_u(args.idor_user_a),
            user_b=_parse_u(args.idor_user_b),
            test_endpoints=eps,
        )

    # ===== Build config =====
    config = ScanConfig(
        url=url,
        params=parse_params(args.params),
        method=args.method,
        cookie=args.cookie,
        delay=args.delay,
        timeout=args.timeout,
        insecure=args.insecure,
        crawl=args.crawl,
        checks_enabled=checks_enabled,
        auth_profile=auth_profile,
        idor_profile=idor_profile,
        openapi_path=args.openapi,
        api_auto_detect=args.api_auto_detect,
        jwt_scan=args.jwt_scan,
    )

    print(f"\n  Target:  {url}")
    print(f"  Method:  {args.method}")
    print(f"  Crawl:   {args.crawl}")
    print(f"  Delay:   {args.delay}s")
    print()

    # ===== Run scan =====
    result = run_scan(config, progress_callback=print_progress)

    # ===== Print CLI summary =====
    print_summary(result)

    # ===== Save to SQLite =====
    if not args.no_save:
        try:
            scan_id = save_scan(result)
            print(f"\n  [DB] Saved scan #{scan_id} to database")
        except Exception as e:
            print(f"\n  [DB] Warning: could not save scan — {e}")

    # ===== Export reports =====
    if save_json and save_html and save_csv:
        try:
            json_path = save_json(result, prefix=args.output)
            html_path = save_html(result, prefix=args.output)
            csv_path = save_csv(result, prefix=args.output)
            print(f"\n  [JSON] {json_path}")
            print(f"  [HTML] {html_path}")
            print(f"  [CSV]  {csv_path}")
        except Exception as e:
            print(f"\n  [EXPORT] Warning: could not export reports — {e}")
    else:
        print("\n  [EXPORT] Reporters pending Part 12 implementation")

    # ===== Fix check diff =====
    if args.fix_check:
        if load_report:
            try:
                old_report = load_report(args.fix_check)
                old_findings = old_report.get("findings", [])
                # Build lightweight objects for diff
                class _F:
                    def __init__(self, d):
                        self.category = d.get("category", "")
                        self.endpoint = d.get("endpoint", "")
                        self.parameter = d.get("parameter", "")
                        self.title = d.get("title", "")
                old_objs = [_F(d) for d in old_findings]
                print_diff(old_objs, result.findings)
            except Exception as e:
                print(f"\n  [DIFF] Could not compare — {e}")
        else:
            print("\n  [DIFF] JSON reporter pending Part 12 implementation")

    print("\n  Done.\n")

    # ===== CI/CD Quality Gate =====
    if args.fail_on:
        SEVERITY_ORDER = {
            "info": 1,
            "low": 2,
            "medium": 3,
            "high": 4,
            "critical": 5
        }
        threshold_rank = SEVERITY_ORDER.get(args.fail_on.lower(), 4)
        violations = [
            f for f in result.findings
            if SEVERITY_ORDER.get(f.severity.lower(), 0) >= threshold_rank
        ]
        if violations:
            print(f"  [CI GATE: FAILED] Found {len(violations)} finding(s) with severity >= {args.fail_on.upper()}")
            for v in violations[:5]:
                print(f"    - [{v.severity.upper()}] {v.title} ({v.endpoint})")
            if len(violations) > 5:
                print(f"    ... and {len(violations) - 5} more")
            sys.exit(1)
        else:
            print(f"  [CI GATE: PASSED] 0 findings meet or exceed severity threshold '{args.fail_on.upper()}'.")
            sys.exit(0)


if __name__ == "__main__":
    main()
