from __future__ import annotations

import re


def regex_match(pattern, value):
    if not pattern:
        return False
    try:
        return bool(re.search(pattern, str(value), re.I))
    except re.error:
        return False


def evaluate_targets(rule, targets):
    allow_pattern = str(rule.get("allow_pattern") or "")
    deny_pattern = str(rule.get("deny_pattern") or "")
    reasons = []
    if deny_pattern and any(regex_match(deny_pattern, item) for item in targets):
        reasons.append("命中拒绝正则")
    if allow_pattern and not any(regex_match(allow_pattern, item) for item in targets):
        reasons.append("未匹配允许正则")
    return (not reasons, "; ".join(reasons) if reasons else "通过")


def evaluate_threshold(rule, value):
    operator = str(rule.get("threshold_operator") or ">=")
    threshold = rule.get("threshold_value", rule.get("min_value", None))
    if threshold in (None, ""):
        return True, ""
    if value is None or value == "":
        return False, "missing numeric value"
    try:
        actual = float(value)
        target = float(threshold)
    except (TypeError, ValueError):
        return False, "invalid numeric value"
    operations = {
        ">": actual > target,
        ">=": actual >= target,
        "<": actual < target,
        "<=": actual <= target,
        "==": actual == target,
        "!=": actual != target,
    }
    passed = operations.get(operator, actual >= target)
    return passed, "" if passed else f"value={actual:g} {operator} {target:g} is false"
