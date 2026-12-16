PLUGIN = {
    "name": "Onboarding Check - Memory",
    "kind": "server",
    "onboarding": True,
    "description": "Payload returns memory in MB; server applies allow/deny regex or threshold",
}

PROBE_FUNCTION = "probe_onboard_memory"


def default_rules():
    # Default verification rules are intentionally empty.
    return []
def probe_code():
    return '''
def probe_onboard_memory():
    try:
        with open("/proc/meminfo", "r") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except Exception:
        pass
    return 0
'''


def evaluate(rule, value, client_ip):
    from server_core.onboard_rules import evaluate_targets, evaluate_threshold
    ok, detail = evaluate_threshold(rule, value)
    if not ok:
        detail = f"memory_mb {detail}"
    if ok and (rule.get("allow_pattern") or rule.get("deny_pattern")):
        ok, detail = evaluate_targets(rule, [value])
    return {"id": rule.get("id", ""), "name": rule.get("name", ""), "plugin": "onboard_memory", "passed": ok, "detail": detail or f"memory_mb={value}"}
