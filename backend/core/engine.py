"""
WebShield — Main Scan Orchestrator
Runs discovery, checks, dedupe, scoring, returns ScanResult.
"""
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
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

        # ===== Step 1: Baseline Fetch (Retry + HTTP fallback for HTTP-only targets) =====
        if progress_callback:
            progress_callback("discovery", 2, "Connecting to target baseline...")

        baseline_resp = None
        for attempt in range(2):
            baseline_resp = client.get("/")
            if baseline_resp is not None:
                break
            if attempt == 0:
                time.sleep(0.4)

        if baseline_resp is None and config.url.startswith("https://"):
            http_url = "http://" + config.url[len("https://"):]
            http_client = HttpClient(
                base_url=http_url,
                cookie=config.cookie,
                delay=config.delay,
                timeout=config.timeout,
                insecure=config.insecure,
            )
            fallback_resp = http_client.get("/")
            if fallback_resp is not None:
                baseline_resp = fallback_resp
                client = http_client
                config.url = http_url

        baseline_text = baseline_resp.text if baseline_resp else ""

        if baseline_resp is None:
            result.findings = []
            result.duration = round(time.time() - start_time, 2)
            result.total_requests = client.request_count
            if progress_callback:
                progress_callback("done", 100, "Target unreachable — 0 finding(s)")
            return result

        # ===== Step 2: Endpoint Discovery (redirect-aware, reuses baseline_resp) =====
        if progress_callback:
            progress_callback("discovery", 5, "Discovering endpoints & forms...")

        if config.crawl:
            targets = discover_targets(config.url, client, initial_resp=baseline_resp)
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

        # ===== Step 2b: OpenAPI Ingestion & Auto-detection =====
        openapi_spec = None
        if config.openapi_path:
            if progress_callback:
                progress_callback("openapi", 8, "Loading OpenAPI specification...")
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
                progress_callback("openapi", 8, "Probing OpenAPI/Swagger documentation...")
            openapi_spec = detect_openapi(config.url, client)

        if openapi_spec:
            api_targets = parse_openapi(openapi_spec, base_url=config.url)
            for at in api_targets:
                if not any(t.endpoint == at.endpoint and t.method == at.method for t in targets):
                    targets.append(at)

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
        site_only_checks = {"SSL_TLS", "DNSRecon"}
        completed_count = 0
        progress_lock = threading.Lock()

        def _run_module(check_name: str) -> List[Finding]:
            mod_findings: List[Finding] = []
            check_cls = AVAILABLE_CHECKS[check_name]
            if check_name == "IDOR":
                check = check_cls(idor_profile=config.idor_profile)
                try:
                    dummy_target = targets[0] if targets else ScanTarget(endpoint=config.url)
                    res = check.run(dummy_target, client, baseline_text, idor_profile=config.idor_profile)
                    if res:
                        mod_findings.extend(res)
                except Exception as e:
                    print(f"[!] IDOR error: {e}")
                return mod_findings

            check = check_cls()
            run_targets = targets[:1] if check_name in site_only_checks else targets
            for target in run_targets:
                try:
                    res = check.run(target, client, baseline_text)
                    if res:
                        mod_findings.extend(res)
                except RuntimeError as budget_err:
                    print(f"[i] {check_name} stopped at request budget: {budget_err}")
                    break
                except Exception as e:
                    print(f"[!] {check_name} error on {target.endpoint}: {e}")
            return mod_findings

        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {pool.submit(_run_module, name): name for name in enabled_checks}
            for fut in as_completed(futures):
                name = futures[fut]
                try:
                    all_findings.extend(fut.result())
                except Exception as e:
                    print(f"[!] Module {name} failed: {e}")
                with progress_lock:
                    completed_count += 1
                    pct = 15 + int((completed_count / total_modules) * 80)
                    if progress_callback:
                        progress_callback(name, pct, f"Completed {name} check ({completed_count}/{total_modules})")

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
