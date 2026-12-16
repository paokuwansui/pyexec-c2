PLUGIN = {
    "name": "Windows Protocol Upgrade",
    "commands": ["wupgrade"],
    "platform": "windows",
    "risk": "R2",
    "description": "Switch reconnect host, port, and protocol; optionally set token and key",
    "write_disk": False,
}


def run(runtime, args):
    payload = {}
    for key in ("protocol", "host", "port", "url", "token", "key", "transport_code"):
        value = args.get(key)
        if value not in (None, ""):
            payload[key] = value
    if not payload:
        return {"error": "no upgrade parameters supplied"}
    result = runtime.prepare_upgrade(payload)
    runtime.emit(runtime.stringify(result))
    return result
