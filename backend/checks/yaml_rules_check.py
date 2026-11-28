"""
WebShield — Custom YAML Rules Check
Executes user-defined declarative rules against scan targets.
"""
import re
import time
import json
from typing import List, Optional
from urllib.parse import urljoin

from backend.checks.base_check import BaseCheck
from backend.core.models import ScanTarget, Finding
from backend.core.http_client import HttpClient
from backend.core.yaml_rules import load_rules, YamlRule


class YamlRuleCheck(BaseCheck):
    """Executes validated YAML custom detection rules against scanned targets."""

    category = "CustomRules"

    def __init__(self, rules: Optional[List[YamlRule]] = None):
        self.rules = rules if rules is not None else load_rules()

    def run(self, target: ScanTarget, client: HttpClient,
            baseline: Optional[str] = None,
            rules: Optional[List[YamlRule]] = None) -> List[Finding]:
        findings: List[Finding] = []
        active_rules = rules if rules is not None else self.rules
        if not active_rules:
            return findings

        for rule in active_rules:
            method = rule.match.http.upper()
            target_url = target.endpoint
            if rule.match.path:
                target_url = urljoin(client.base_url, rule.match.path)

            start_t = time.time()
            if method == "POST":
                resp = client.post(target_url, data=target.params)
            else:
                resp = client.get(target_url, params=target.params if not rule.match.path else None)
            elapsed = time.time() - start_t

            if not resp and rule.match.type != "time_delay":
                continue

            match_type = rule.match.type.lower()
            matched = False
            evidence_str = ""

            # 1. body_regex
            if match_type == "body_regex" and rule.match.pattern:
                if resp and resp.text:
                    m = re.search(rule.match.pattern, resp.text, re.IGNORECASE)
                    if m:
                        matched = True
                        evidence_str = f"Pattern '{rule.match.pattern}' matched: '{m.group(0)[:80]}'"

            # 2. header_present
            elif match_type == "header_present" and rule.match.header:
                if resp and resp.headers:
                    h_lower = rule.match.header.lower()
                    for k, v in resp.headers.items():
                        if k.lower() == h_lower:
                            matched = True
                            evidence_str = f"Header found: '{k}: {v}'"
                            break

            # 3. status_code
            elif match_type == "status_code" and rule.match.status_code is not None:
                if resp and resp.status_code == rule.match.status_code:
                    matched = True
                    evidence_str = f"Response status code matched: {resp.status_code}"

            # 4. json_path
            elif match_type == "json_path" and rule.match.json_path:
                if resp and resp.text:
                    try:
                        j_data = json.loads(resp.text)
                        key = rule.match.json_path.lstrip("$.")
                        if isinstance(j_data, dict) and key in j_data:
                            val = str(j_data[key])
                            if not rule.match.pattern or re.search(rule.match.pattern, val, re.IGNORECASE):
                                matched = True
                                evidence_str = f"JSON key '{key}' matched value: '{val[:60]}'"
                    except Exception:
                        pass

            # 5. time_delay
            elif match_type == "time_delay":
                thresh = rule.match.threshold_seconds or 2.0
                if elapsed >= thresh:
                    matched = True
                    evidence_str = f"Response duration ({elapsed:.2f}s) exceeded threshold ({thresh:.2f}s)"

            if matched:
                findings.append(self._make_finding(
                    title=f"Custom Rule [{rule.id}]: {rule.info.name}",
                    severity=rule.info.severity.capitalize(),
                    confidence="High",
                    endpoint=target_url,
                    method=method,
                    parameter=rule.match.pattern or rule.match.header or "match",
                    payload=rule.id,
                    evidence=evidence_str,
                    remediation=rule.info.remediation,
                ))

        return findings
