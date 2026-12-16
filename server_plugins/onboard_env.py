from server_core.onboard_rules import evaluate_targets

PLUGIN = {
    "name": "Onboarding Check - Environment Variables",
    "kind": "server",
    "onboarding": True,
    "description": "Payload returns environment variable names; server applies allow/deny regex",
}

PROBE_FUNCTION = "probe_onboard_env"


def default_rules():
    # Default verification rules are intentionally empty.
    return []
def probe_code():
    return '''
def probe_onboard_env():
    import os
    return sorted(os.environ.keys())
'''


def evaluate(rule, value, client_ip):
    targets = value if isinstance(value, list) else [value]
    passed, detail = evaluate_targets(rule, targets)
    return {"id": rule.get("id", ""), "name": rule.get("name", ""), "plugin": "onboard_env", "passed": passed, "detail": detail}
