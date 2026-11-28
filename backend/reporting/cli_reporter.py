"""
WebShield — CLI Reporter
Color-coded terminal output.
"""
from backend.core.models import ScanResult
from backend.config.settings import SEVERITY_COLORS


class Colors:
    """ANSI color codes."""
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[31m"
    GREEN = "\033[32m"
    YELLOW = "\033[33m"
    BLUE = "\033[34m"
    MAGENTA = "\033[35m"
    CYAN = "\033[36m"


SEVERITY_ANSI = {
    "Critical": Colors.RED + Colors.BOLD,
    "High": Colors.RED,
    "Medium": Colors.YELLOW,
    "Low": Colors.BLUE,
    "Info": Colors.CYAN,
}


def print_banner():
    """Print startup ethical disclaimer."""
    print("=" * 70)
    print(f"{Colors.CYAN}{Colors.BOLD}  WebShield Toolkit — Authorized Security Scanner{Colors.RESET}")
    print("=" * 70)
    print(f"{Colors.YELLOW}  [!] AUTHORIZED TARGETS ONLY{Colors.RESET}")
    print(f"  Scan only localhost or explicitly authorized systems.")
    print(f"  Unauthorized scanning is illegal.")
    print("=" * 70)


def print_progress(module: str, pct: int, message: str):
    """Print inline progress update."""
    print(f"  [{pct:3d}%] {module:15s} — {message}")


def print_summary(result: ScanResult):
    """Print scan summary + findings table."""
    counts = result.count_by_severity()

    print("\n" + "=" * 70)
    print(f"{Colors.BOLD}  SCAN SUMMARY{Colors.RESET}")
    print("=" * 70)
    print(f"  Target:      {result.config.url}")
    print(f"  Duration:    {result.duration}s")
    print(f"  Requests:    {result.total_requests}")
    print(f"  Started:     {result.started_at}")
    print(f"  Total finds: {len(result.findings)}")
    print()

    # Severity counts
    print(f"  {Colors.BOLD}Severity Breakdown:{Colors.RESET}")
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        c = counts.get(sev, 0)
        color = SEVERITY_ANSI.get(sev, Colors.RESET)
        bar = "#" * min(c, 40)
        print(f"    {color}{sev:10s}{Colors.RESET}  {c:3d}  {bar}")

    # Findings table
    if result.findings:
        print("\n" + "=" * 70)
        print(f"{Colors.BOLD}  FINDINGS ({len(result.findings)}){Colors.RESET}")
        print("=" * 70)

        for f in result.findings:
            color = SEVERITY_ANSI.get(f.severity, Colors.RESET)
            print(f"\n  {color}[{f.severity.upper():8s}]{Colors.RESET} {f.finding_id} — {f.title}")
            print(f"    {Colors.DIM}Category:{Colors.RESET}  {f.category}")
            print(f"    {Colors.DIM}Endpoint:{Colors.RESET}  {f.endpoint}")
            print(f"    {Colors.DIM}Parameter:{Colors.RESET} {f.parameter}")
            if f.payload and f.payload != "N/A":
                print(f"    {Colors.DIM}Payload:{Colors.RESET}   {f.payload}")
            print(f"    {Colors.DIM}Evidence:{Colors.RESET}  {f.evidence[:120]}")
            print(f"    {Colors.DIM}Remediation:{Colors.RESET} {f.remediation}")

    else:
        print(f"\n  {Colors.GREEN}[OK] No vulnerabilities found!{Colors.RESET}")

    print("\n" + "=" * 70)


def print_diff(old_findings: list, new_findings: list):
    """Print resolved vs remaining vs new findings."""
    old_keys = {(f.category, f.endpoint, f.parameter, f.title) for f in old_findings}
    new_keys = {(f.category, f.endpoint, f.parameter, f.title) for f in new_findings}

    resolved = old_keys - new_keys
    remaining = old_keys & new_keys
    new_issues = new_keys - old_keys

    print("\n" + "=" * 70)
    print(f"{Colors.BOLD}  FIX VERIFICATION DIFF{Colors.RESET}")
    print("=" * 70)
    print(f"  {Colors.GREEN}Resolved:  {len(resolved)}{Colors.RESET}")
    print(f"  {Colors.YELLOW}Remaining: {len(remaining)}{Colors.RESET}")
    print(f"  {Colors.RED}New:       {len(new_issues)}{Colors.RESET}")

    if resolved:
        print(f"\n  {Colors.GREEN}RESOLVED:{Colors.RESET}")
        for key in resolved:
            print(f"    [FIXED] {key[3]}  ({key[0]} @ {key[1]})")

    if new_issues:
        print(f"\n  {Colors.RED}NEW ISSUES:{Colors.RESET}")
        for key in new_issues:
            print(f"    [NEW]   {key[3]}  ({key[0]} @ {key[1]})")

    print("=" * 70)
