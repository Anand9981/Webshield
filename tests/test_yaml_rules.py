"""
WebShield — Custom YAML Rules & CI Quality Gate Tests
Validates schema parsing, body regex signature matching, and CLI --fail-on exit codes.
"""
import sys
import subprocess
import pytest
from pydantic import ValidationError

from backend.core.http_client import HttpClient
from backend.core.models import ScanTarget
from backend.core.yaml_rules import load_rules, YamlRule, RuleInfo, RuleMatch, YamlRuleCheck


def test_yaml_rule_loader_validates_schema():
    rules = load_rules("rules")
    assert len(rules) >= 1, "Failed to load rules from rules/ directory"
    django_rule = next((r for r in rules if r.id == "django-debug-page"), None)
    assert django_rule is not None, "Missing example_django_debug rule"
    assert django_rule.info.severity == "High"
    assert django_rule.match.type == "body_regex"

    # Invalid rule missing required 'info' must raise ValidationError
    with pytest.raises(ValidationError):
        YamlRule.model_validate({"id": "broken-rule", "match": {"type": "status_code"}})


def test_yaml_rule_body_regex_match(vuln_server):
    client = HttpClient(vuln_server)
    rule = YamlRule(
        id="debug-comment-rule",
        info=RuleInfo(
            name="Exposed Debug Comment",
            severity="Medium",
            description="HTML contains debug mode comment",
            remediation="Remove HTML debug comments before deploying.",
        ),
        match=RuleMatch(
            type="body_regex",
            pattern=r"DEBUG_MODE=True",
            http="GET",
        ),
    )

    check = YamlRuleCheck(rules=[rule])
    target = ScanTarget(endpoint=vuln_server + "/", method="GET")
    findings = check.run(target, client, rules=[rule])
    client.close()

    assert len(findings) == 1
    assert findings[0].category == "CustomRules"
    assert "Exposed Debug Comment" in findings[0].title


def test_fail_on_high_exits_1(vuln_server):
    """Vulnerable target has High/Critical findings → --fail-on high must exit 1."""
    cmd = [
        sys.executable,
        "backend/scanner.py",
        "--url", vuln_server,
        "--fail-on", "high",
        "--no-save",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 1, f"Expected exit code 1, got {proc.returncode}. Output:\n{proc.stdout}"
    assert "[CI GATE: FAILED]" in proc.stdout


def test_fail_on_high_exits_0_when_clean(secure_server):
    """Secure target has 0 High/Critical findings → --fail-on high must exit 0."""
    cmd = [
        sys.executable,
        "backend/scanner.py",
        "--url", secure_server,
        "--fail-on", "high",
        "--no-save",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    assert proc.returncode == 0, f"Expected exit code 0, got {proc.returncode}. Output:\n{proc.stdout}"
    assert "[CI GATE: PASSED]" in proc.stdout
