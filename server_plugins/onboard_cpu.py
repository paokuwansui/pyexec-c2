PLUGIN = {
    "name": "Onboarding Check - CPU",
    "kind": "server",
    "onboarding": True,
    "description": "Payload returns CPU core count; server applies allow/deny regex or threshold",
}

PROBE_FUNCTION = "probe_onboard_cpu"


def default_rules():
    # Default verification rules are intentionally empty.
    return []
def probe_code():
    return '''
def probe_onboard_cpu():
    import os
    return os.cpu_count() or 1
'''


def evaluate(rule, value, client_ip):
    from server_core.onboard_rules import evaluate_targets, evaluate_threshold
    ok, detail = evaluate_threshold(rule, value)
    if not ok:
        detail = f"cpu_count {detail}"
    if ok and (rule.get("allow_pattern") or rule.get("deny_pattern")):
        ok, detail = evaluate_targets(rule, [value])
    return {"id": rule.get("id", ""), "name": rule.get("name", ""), "plugin": "onboard_cpu", "passed": ok, "detail": detail or f"cpu_count={value}"}
