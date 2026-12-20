import secrets
import select
import socket
import threading
import time
import urllib.parse

PLUGIN = {
    "name": "Windows TCP 端口转发",
    "commands": ["wportfwd"],
    "platform": "windows",
    "risk": "R3",
    "description": "Listen on a target-side TCP port and forward all connections to an IP/domain:port or URL:port",
    "write_disk": False,
}


def _forwards(runtime):
    forwards = runtime.shared.get("port_forwarders")
    if forwards is None:
        forwards = {}
        runtime.shared["port_forwarders"] = forwards
    return forwards


def _parse_port(value, label):
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be an integer") from exc
    if port < 1 or port > 65535:
        raise ValueError(f"{label} must be between 1 and 65535")
    return port


def _parse_target(raw):
    text = str(raw or "").strip()
    if not text:
        raise ValueError("target is required (host:port or URL:port)")
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        if parsed.username or parsed.password:
            raise ValueError("target URL must not contain credentials")
        if parsed.path not in {"", "/"}:
            raise ValueError("target URL must not contain a path")
        if parsed.query or parsed.fragment:
            raise ValueError("target URL must not contain query or fragment")
        host = parsed.hostname or ""
        if not host:
            raise ValueError("target URL host is required")
        scheme = (parsed.scheme or "").lower()
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("target port is invalid") from exc
        if port is None:
            if scheme == "http":
                port = 80
            elif scheme == "https":
                port = 443
            else:
                raise ValueError("target URL must include an explicit port")
        return host, _parse_port(port, "target port"), scheme
    if text.startswith("["):
        end = text.find("]")
        if end < 0 or end + 1 >= len(text) or text[end + 1] != ":":
            raise ValueError("IPv6 target must use [address]:port")
        host = text[1:end]
        port_text = text[end + 2:]
    else:
        if text.count(":") != 1:
            raise ValueError("target must be host:port or URL:port")
        host, port_text = text.rsplit(":", 1)
    host = host.strip()
    if not host or any(ch.isspace() for ch in host) or any(ch in host for ch in "/\\#?@"):
        raise ValueError("target host is invalid")
    return host, _parse_port(port_text, "target port"), ""


def _summary(state, status="running"):
    with state["lock"]:
        return {
            "ok": True,
            "forward_id": state["id"],
            "status": status,
            "listen_host": state["listen_host"],
            "listen_port": state["listen_port"],
            "target": f"{state['target_host']}:{state['target_port']}",
            "target_host": state["target_host"],
            "target_port": state["target_port"],
            "scheme": state["scheme"],
            "accepted": state["accepted"],
            "active": state["active"],
            "failed": state["failed"],
            "dropped": state["dropped"],
            "bytes_up": state["bytes_up"],
            "bytes_down": state["bytes_down"],
            "max_connections": state["max_connections"],
            "started_at": state["started_at"],
        }


def _relay(state, client, upstream):
    peers = {client: upstream, upstream: client}
    readable = [client, upstream]
    while readable and not state["stop"].is_set():
        try:
            ready, _, _ = select.select(readable, [], [], 0.5)
        except (OSError, ValueError):
            break
        if not ready:
            continue
        for source in list(ready):
            other = peers[source]
            try:
                data = source.recv(65536)
            except (OSError, socket.timeout):
                readable = []
                break
            if not data:
                try:
                    readable.remove(source)
                except ValueError:
                    pass
                try:
                    other.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                continue
            try:
                other.sendall(data)
            except OSError:
                readable = []
                break
            with state["lock"]:
                if source is client:
                    state["bytes_up"] += len(data)
                else:
                    state["bytes_down"] += len(data)


def _handle_client(state, connection_id, client):
    upstream = None
    try:
        upstream = socket.create_connection((state["target_host"], state["target_port"]), timeout=10)
        upstream.settimeout(None)
        with state["lock"]:
            if state["stop"].is_set():
                return
            item = state["connections"].get(connection_id)
            if not item:
                return
            item["upstream"] = upstream
        _relay(state, client, upstream)
    except Exception:
        with state["lock"]:
            state["failed"] += 1
    finally:
        for sock in (client, upstream):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        with state["lock"]:
            state["connections"].pop(connection_id, None)
            state["active"] = max(0, state["active"] - 1)


def _accept_loop(state):
    server = state["server"]
    try:
        server.settimeout(0.5)
    except OSError:
        return
    while not state["stop"].is_set():
        try:
            client, _ = server.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        if state["stop"].is_set():
            try:
                client.close()
            except OSError:
                pass
            break
        try:
            client.settimeout(None)
        except OSError:
            pass
        with state["lock"]:
            if state["active"] >= state["max_connections"]:
                state["dropped"] += 1
                try:
                    client.close()
                except OSError:
                    pass
                continue
            state["next_connection"] += 1
            connection_id = f"{state['id']}-{state['next_connection']}"
            state["active"] += 1
            state["accepted"] += 1
            state["connections"][connection_id] = {"client": client, "upstream": None}
        threading.Thread(
            target=_handle_client,
            args=(state, connection_id, client),
            daemon=True,
        ).start()


def run(runtime, args):
    forwards = _forwards(runtime)
    op = str(args.get("op") or "start").strip().lower()
    if op in {"list", "status"}:
        forward_id = str(args.get("forward_id") or args.get("id") or "")
        items = []
        for fid, state in list(forwards.items()):
            if forward_id and fid != forward_id:
                continue
            items.append(_summary(state))
        return {"ok": True, "forwards": items}
    if op == "stop":
        forward_id = str(args.get("forward_id") or args.get("id") or "")
        if not forward_id and args.get("port") is not None:
            try:
                wanted_port = _parse_port(args.get("port"), "port")
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            for fid, state in list(forwards.items()):
                if state["listen_port"] == wanted_port:
                    forward_id = fid
                    break
        if not forward_id and len(forwards) == 1:
            forward_id = next(iter(forwards))
        state = forwards.pop(forward_id, None)
        if state is None:
            return {"ok": False, "error": "forwarder not found", "forward_id": forward_id}
        state["stop"].set()
        try:
            state["server"].close()
        except OSError:
            pass
        accept_thread = state.get("thread")
        if accept_thread is not None and accept_thread is not threading.current_thread():
            try:
                accept_thread.join(timeout=1.5)
            except Exception:
                pass
        with state["lock"]:
            for item in list(state["connections"].values()):
                for key in ("client", "upstream"):
                    sock = item.get(key)
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
            state["connections"].clear()
            state["active"] = 0
        summary = _summary(state, "stopped")
        runtime.emit(f"portfwd stopped id={forward_id}")
        return summary
    if op != "start":
        return {"ok": False, "error": f"unknown op: {op}"}

    listen_host = str(args.get("listen_host") or "0.0.0.0").strip() or "0.0.0.0"
    raw_port = args.get("port") if args.get("port") is not None else args.get("listen_port")
    try:
        listen_port = _parse_port(raw_port, "listen port")
        target_raw = args.get("target") or args.get("url") or args.get("remote") or ""
        if not target_raw and args.get("target_host") and args.get("target_port") is not None:
            target_raw = f"{args.get('target_host')}:{args.get('target_port')}"
        target_host, target_port, scheme = _parse_target(target_raw)
        max_connections = max(1, min(int(args.get("max_connections", 256)), 4096))
    except (TypeError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}

    family = socket.AF_INET6 if ":" in listen_host else socket.AF_INET
    server = socket.socket(family, socket.SOCK_STREAM)
    try:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((listen_host, listen_port))
        server.listen(128)
    except OSError as exc:
        try:
            server.close()
        except OSError:
            pass
        return {"ok": False, "error": f"listen failed: {exc}"}

    forward_id = f"pf_{secrets.token_hex(6)}"
    state = {
        "id": forward_id,
        "listen_host": listen_host,
        "listen_port": listen_port,
        "target_host": target_host,
        "target_port": target_port,
        "scheme": scheme,
        "server": server,
        "stop": threading.Event(),
        "lock": threading.Lock(),
        "connections": {},
        "active": 0,
        "accepted": 0,
        "failed": 0,
        "dropped": 0,
        "bytes_up": 0,
        "bytes_down": 0,
        "max_connections": max_connections,
        "next_connection": 0,
        "started_at": time.time(),
    }
    forwards[forward_id] = state
    accept_thread = threading.Thread(target=_accept_loop, args=(state,), daemon=True)
    state["thread"] = accept_thread
    accept_thread.start()
    summary = _summary(state)
    runtime.emit(
        f"portfwd started id={forward_id} listen={listen_host}:{listen_port} target={target_host}:{target_port}"
    )
    return summary
