"""
WebShield — Declarative YAML Custom Rules Engine
Loads, validates, and manages user-defined security scanning signatures.
"""
import os
from typing import List, Optional
import yaml
from pydantic import BaseModel


class RuleInfo(BaseModel):
    name: str
    severity: str = "Medium"
    description: str = ""
    remediation: str = "Follow security best practices to resolve this finding."


class RuleMatch(BaseModel):
    type: str  # body_regex, header_present, status_code, json_path, time_delay
    pattern: Optional[str] = None
    path: Optional[str] = None
    header: Optional[str] = None
    status_code: Optional[int] = None
    json_path: Optional[str] = None
    threshold_seconds: Optional[float] = 2.0
    http: str = "GET"


class YamlRule(BaseModel):
    id: str
    info: RuleInfo
    match: RuleMatch


def load_rules(rules_dir: str = "rules") -> List[YamlRule]:
    """
    Scans a directory for .yaml/.yml rule definitions, validating each with Pydantic.
    """
    rules: List[YamlRule] = []
    target_dir = rules_dir
    if not os.path.exists(target_dir):
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        target_dir = os.path.join(project_root, rules_dir)

    if not os.path.exists(target_dir):
        return rules

    for root, _, files in os.walk(target_dir):
        for fname in files:
            if fname.endswith((".yaml", ".yml")):
                fpath = os.path.join(root, fname)
                try:
                    with open(fpath, "r", encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                    if isinstance(data, dict):
                        rule = YamlRule.model_validate(data)
                        rules.append(rule)
                except Exception as e:
                    print(f"[!] Warning: failed to parse YAML rule '{fname}': {e}")

    return rules


def __getattr__(name):
    if name == "YamlRuleCheck":
        from backend.checks.yaml_rules_check import YamlRuleCheck
        return YamlRuleCheck
    raise AttributeError(f"module '{__name__}' has no attribute '{name}'")
