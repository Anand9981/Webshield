"""
WebShield API — Custom YAML Rules Routes
Provides endpoints to list and dynamically reload declarative security rules.
"""
from typing import List, Dict, Any
from fastapi import APIRouter
from backend.core.yaml_rules import load_rules, YamlRule

router = APIRouter(prefix="/api/rules", tags=["Rules"])

_LOADED_RULES: List[YamlRule] = []


def _get_rules(reload: bool = False) -> List[YamlRule]:
    global _LOADED_RULES
    if reload or not _LOADED_RULES:
        _LOADED_RULES = load_rules()
    return _LOADED_RULES


@router.get("", response_model=List[Dict[str, Any]])
def list_rules():
    """
    Returns all active custom YAML detection rules loaded in the engine.
    """
    rules = _get_rules()
    return [r.model_dump() for r in rules]


@router.post("/reload")
def reload_rules():
    """
    Forces a hot-reload of custom YAML rules from the rules/ directory.
    """
    rules = _get_rules(reload=True)
    return {
        "status": "ok",
        "total_rules": len(rules),
        "rules": [r.id for r in rules]
    }
