from server_core.onboard_rules import evaluate_targets

PLUGIN = {
    "name": "上线校验-来源 IP",
    "kind": "server",
    "onboarding": True,
    "description": "服务端直接校验回连 IP，不下发探针",
}

PROBE_FUNCTION = ""


def default_rules():
    # Default verification rules are intentionally empty.
    return []
def probe_code():
    return ""


def evaluate(rule, value, client_ip):
    passed, detail = evaluate_targets(rule, [client_ip or ""])
    return {"id": rule.get("id", ""), "name": rule.get("name", ""), "plugin": "onboard_ip", "passed": passed, "detail": detail}
