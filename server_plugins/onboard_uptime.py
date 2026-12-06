PLUGIN = {
    "name": "上线校验-运行时长",
    "kind": "server",
    "onboarding": True,
    "description": "载荷端返回系统运行时长，服务端执行允许/拒绝正则或最小阈值",
}

PROBE_FUNCTION = "probe_onboard_uptime"


def default_rules():
    # Default verification rules are intentionally empty.
    return []
def probe_code():
    return '''
def probe_onboard_uptime():
    try:
        with open("/proc/uptime", "r") as fh:
            return int(float(fh.read().split()[0]))
    except Exception:
        return 0
'''


def evaluate(rule, value, client_ip):
    from server_core.onboard_rules import evaluate_targets, evaluate_threshold
    ok, detail = evaluate_threshold(rule, value)
    if not ok:
        detail = f"uptime_seconds {detail}"
    if ok and (rule.get("allow_pattern") or rule.get("deny_pattern")):
        ok, detail = evaluate_targets(rule, [value])
    return {"id": rule.get("id", ""), "name": rule.get("name", ""), "plugin": "onboard_uptime", "passed": ok, "detail": detail or f"uptime_seconds={value}"}
