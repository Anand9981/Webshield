"""
WebShield — Main Scan Orchestrator
Runs discovery, checks, dedupe, scoring, returns ScanResult.
"""
import time
from typing import List, Callable, Optional
from backend.core.models import ScanConfig, ScanTarget, Finding, ScanResult
from backend.core.http_client import HttpClient
from backend.core.discovery import discover_targets
from backend.core.auth import auto_login
from backend.core.api_parser import detect_openapi, parse_openapi
from backend.core.jwt_analyzer import find_jwts, decode_jwt, analyze_jwt
from backend.core.scoring import (
    dedupe, assign_finding_ids, sort_by_severity,
    filter_false_positives, count_by_severity
)
from backend.checks import AVAILABLE_CHECKS


def run_scan(config: ScanConfig,
             progress_callback: Optional[Callable] = None) -> ScanResult:
    """
    Run full scan on target.

    progress_callback(module: str, pct: int, message: str)
    """
    start_time = time.time()
    result = ScanResult(config=config)

    client = HttpClient(
        base_url=config.url,
        cookie=config.cookie,
        delay=config.delay,
        timeout=config.timeout,
        insecure=config.insecure,
    )

    try:
        # ===== Step 0: Auto-login if auth profile configured =====
        if config.auth_profile:
            if progress_callback:
                progress_callback("auth", 2, "Authenticating session...")
            success, auth_cookie = auto_login(config.auth_profile, client)
            if success and auth_cookie:
                client.set_cookie(auth_cookie)
                if not config.cookie:
                    config.cookie = auth_cookie

        # ===== Step 1: Discovery =====
        if progress_callback:
            progress_callback("discovery", 0, "Discovering endpoints...")

        if config.crawl:
            targets = discover_targets(config.url, client)
        else:
            targets = [ScanTarget(
                endpoint=config.url,
                method=config.method,
                params=config.params,
                source="manual",
            )]

        # Ensure base URL always tested
        base_endpoint = config.url.rstrip("/")
        base_target = ScanTarget(
            endpoint=base_endpoint + "/",
            method="GET",
            params=config.params,
            source="base",
        )
        has_base = any(t.endpoint.rstrip("/") == base_endpoint and not t.params for t in targets)
        if not has_base:
            targets.insert(0, base_target)

        # ===== Step 1b: OpenAPI Ingestion & Auto-detection =====
        openapi_spec = None
        if config.openapi_path:
            if progress_callback:
                progress_callback("openapi", 6, "Loading OpenAPI specification...")
            try:
                import json, os
                if config.openapi_path.startswith(("http://", "https://")):
                    r = client.get(config.openapi_path)
                    if r and r.status_code == 200:
                        openapi_spec = r.json()
                elif os.path.exists(config.openapi_path):
                    with open(config.openapi_path, "r", encoding="utf-8") as f:
                        openapi_spec = json.load(f)
            except Exception as e:
                print(f"[!] Error loading OpenAPI spec from {config.openapi_path}: {e}")

        elif config.api_auto_detect:
            if progress_callback:
                progress_callback("openapi", 6, "Probing OpenAPI/Swagger documentation...")
            openapi_spec = detect_openapi(config.url, client)

        if openapi_spec:
            api_targets = parse_openapi(openapi_spec, base_url=config.url)
            for at in api_targets:
                if not any(t.endpoint == at.endpoint and t.method == at.method for t in targets):
                    targets.append(at)

        # ===== Step 2: Baseline fetch =====
        if progress_callback:
            progress_callback("discovery", 10, "Fetching baseline...")

        baseline_resp = client.get("/")
        baseline_text = baseline_resp.text if baseline_resp else ""

        if baseline_resp is None and all(t.source == "base" for t in targets):
            result.findings = []
            result.duration = round(time.time() - start_time, 2)
            result.total_requests = client.request_count
            if progress_callback:
                progress_callback("done", 100, "Target unreachable — 0 finding(s)")
            return result

        # ===== Step 3: Run checks =====
        all_findings: List[Finding] = []
        enabled_checks = [c for c in config.checks_enabled if c in AVAILABLE_CHECKS]
        if config.idor_profile and "IDOR" not in enabled_checks and "IDOR" in AVAILABLE_CHECKS:
            enabled_checks.append("IDOR")

        # Auto-enable APIFuzz if OpenAPI targets or /api/ endpoints are discovered
        has_api_endpoints = any(t.source == "openapi" or "/api" in t.endpoint for t in targets)
        if has_api_endpoints and "APIFuzz" not in enabled_checks and "APIFuzz" in AVAILABLE_CHECKS:
            enabled_checks.append("APIFuzz")

        # JWT Security Inspector on baseline + cookies
        if config.jwt_scan:
            found_tokens = find_jwts(baseline_resp)
            if config.cookie:
                found_tokens.extend(find_jwts(config.cookie))
            for tok in set(found_tokens):
                hdr, pld = decode_jwt(tok)
                jwt_findings = analyze_jwt(hdr, pld, endpoint=config.url, token_sample=tok)
                all_findings.extend(jwt_findings)

        total_modules = len(enabled_checks) or 1

        for idx, check_name in enumerate(enabled_checks):
            pct = 15 + int((idx / total_modules) * 80)
            if progress_callback:
                progress_callback(check_name, pct, f"Running {check_name} check...")

            check_cls = AVAILABLE_CHECKS[check_name]
            if check_name == "IDOR":
                check = check_cls(idor_profile=config.idor_profile)
                try:
                    dummy_target = targets[0] if targets else ScanTarget(endpoint=config.url)
                    target_findings = check.run(dummy_target, client, baseline_text, idor_profile=config.idor_profile)
                    if target_findings:
                        all_findings.extend(target_findings)
                except Exception as e:
                    print(f"[!] IDOR error: {e}")
                continue

            check = check_cls()

            for target in targets:
                try:
                    target_findings = check.run(target, client, baseline_text)
                    if target_findings:
                        all_findings.extend(target_findings)
                except Exception as e:
                    print(f"[!] {check_name} error on {target.endpoint}: {e}")

        # ===== Step 4: Post-process =====
        if progress_callback:
            progress_callback("finalizing", 95, "Deduplicating & scoring...")

        all_findings = dedupe(all_findings)
        all_findings = filter_false_positives(all_findings, baseline_text)
        all_findings = sort_by_severity(all_findings)
        all_findings = assign_finding_ids(all_findings)

        result.findings = all_findings
        result.duration = round(time.time() - start_time, 2)
        result.total_requests = client.request_count

        if progress_callback:
            progress_callback("done", 100, f"Scan complete — {len(all_findings)} finding(s)")

    finally:
        client.close()

    return result
