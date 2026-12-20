import base64
import socket
import threading
import time

PLUGIN = {
    "name": "Windows 反向代理会话",
    "commands": ["wproxy"],
    "platform": "windows",
    "risk": "R3",
    "description": "Provide target-side socket sessions for the server SOCKS5 gateway",
    "write_disk": False,
}


def _sessions(runtime):
    if "proxy_sessions" not in runtime.shared:
        runtime.shared["proxy_sessions"] = {}
    return runtime.shared["proxy_sessions"]


def _close_idle(runtime, sid):
    sessions = _sessions(runtime)
    item = sessions.get(sid)
    if not item or time.monotonic() - item.get("last_activity", 0) < 120:
        return
    sock = sessions.pop(sid, None)
    if sock:
        try:
            sock["sock"].close()
        except Exception:
            pass
        runtime.emit(f"proxy idle close session={sid}")


def _touch(runtime, sid):
    sessions = _sessions(runtime)
    item = sessions.get(sid)
    if not item:
        return
    item["last_activity"] = time.monotonic()
    timer = item.get("timer")
    if timer:
        timer.cancel()
    timer = threading.Timer(125, _close_idle, args=(runtime, sid))
    timer.daemon = True
    item["timer"] = timer
    timer.start()


def _send_all(sock, data, timeout=30.0):
    old = sock.gettimeout()
    sock.settimeout(timeout)
    try:
        sock.sendall(data)
    finally:
        sock.settimeout(old)


def run(runtime, args):
    op = args.get("op", "")
    sessions = _sessions(runtime)
    if op == "open":
        sock = socket.create_connection((args["host"], int(args["port"])), timeout=10)
        sock.settimeout(1.0)
        sid = args["session_id"]
        sessions[sid] = {"sock": sock, "last_activity": time.monotonic(), "timer": None}
        _touch(runtime, sid)
        runtime.emit(f"proxy open {args['host']}:{args['port']} session={sid}")
        return {"session_id": sid, "connected": True}
    if op == "read":
        sid = args["session_id"]
        item = sessions.get(sid)
        if not item:
            return {"eof": True, "error": "unknown session"}
        _touch(runtime, sid)
        sock = item["sock"]
        try:
            data = sock.recv(int(args.get("size", 65536)))
            if not data:
                return {"eof": True, "data_b64": ""}
            return {"eof": False, "data_b64": base64.b64encode(data).decode(), "bytes": len(data)}
        except socket.timeout:
            return {"eof": False, "timeout": True, "data_b64": ""}
    if op == "write":
        sid = args["session_id"]
        item = sessions.get(sid)
        if not item:
            return {"error": "unknown session"}
        _touch(runtime, sid)
        sock = item["sock"]
        data = base64.b64decode(args.get("data_b64", ""))
        _send_all(sock, data)
        return {"bytes": len(data)}
    if op == "close":
        sid = args["session_id"]
        item = sessions.pop(sid, None)
        if item:
            try:
                item.get("timer") and item["timer"].cancel()
                item["sock"].close()
            except Exception:
                pass
        return {"closed": True}
    return {"error": f"unknown proxy op: {op}"}
