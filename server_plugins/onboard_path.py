from server_core.onboard_rules import evaluate_targets

PLUGIN = {
    "name": "Onboarding Check - Runtime Path",
    "kind": "server",
    "onboarding": True,
    "description": "Payload returns cwd, argv0, and exe path; server applies allow/deny regex",
}

PROBE_FUNCTION = "probe_onboard_path"


def default_rules():
    # Default verification rules are intentionally empty.
    return []
def probe_code():
    return '''
def probe_onboard_path():
    import os
    import sys
    return {
        "cwd": os.getcwd(),
        "argv0": sys.argv[0] if sys.argv else "",
        "exe": sys.executable,
    }
'''


def evaluate(rule, value, client_ip):
    if isinstance(value, dict):
        targets = [str(value.get("cwd", "")), str(value.get("argv0", "")), str(value.get("exe", ""))]
    else:
        targets = [str(value or "")]
    passed, detail = evaluate_targets(rule, targets)
    return {"id": rule.get("id", ""), "name": rule.get("name", ""), "plugin": "onboard_path", "passed": passed, "detail": detail}
