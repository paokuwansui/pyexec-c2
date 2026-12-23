import hmac
import secrets
import select
import socket
import struct
import threading
import time

PLUGIN = {
    "name": "Windows SOCKS5 代理监听",
    "commands": ["wsocksd"],
    "platform": "windows",
    "risk": "R3",
    "description": "Run a local SOCKS5 TCP proxy listener on the target host",
    "write_disk": False,
}


def _servers(runtime):
    servers = runtime.shared.get("socksd_servers")
    if servers is None:
        servers = {}
        runtime.shared["socksd_servers"] = servers
    return servers


def _parse_port(value, label):
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("%s must be an integer" % label) from exc
    if port < 1 or port > 65535:
        raise ValueError("%s must be between 1 and 65535" % label)
    return port


def _recv_exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError("client closed")
        buf.extend(chunk)
    return bytes(buf)


def _send_reply(sock, code=0, addr="", port=0):
    try:
        if addr:
            if ":" in addr:
                packed = socket.inet_pton(socket.AF_INET6, addr)
                atyp = 4
            else:
                packed = socket.inet_aton(addr)
                atyp = 1
            sock.sendall(b"\x05" + bytes([code]) + b"\x00" + bytes([atyp]) + packed + struct.pack(">H", int(port)))
            return
    except OSError:
        raise
    except Exception:
        pass
    sock.sendall(b"\x05" + bytes([code]) + b"\x00\x01\x00\x00\x00\x00\x00\x00")


def _handshake(client, state):
    client.settimeout(15.0)
    greeting = _recv_exact(client, 2)
    if greeting[0] != 5:
        return None
    methods = _recv_exact(client, greeting[1])
    if state["auth_required"]:
        if 2 not in methods:
            client.sendall(b"\x05\xff")
            return None
        client.sendall(b"\x05\x02")
        auth_head = _recv_exact(client, 2)
        if auth_head[0] != 1:
            client.sendall(b"\x01\x01")
            return None
        username = _recv_exact(client, auth_head[1])
        password_len = _recv_exact(client, 1)[0]
        password = _recv_exact(client, password_len)
        if not (hmac.compare_digest(username, state["username_bytes"]) and hmac.compare_digest(password, state["password_bytes"])):
            client.sendall(b"\x01\x01")
            return None
        client.sendall(b"\x01\x00")
    else:
        if 0 not in methods:
            client.sendall(b"\x05\xff")
            return None
        client.sendall(b"\x05\x00")
    request = _recv_exact(client, 4)
    if request[0] != 5:
        return None
    if request[1] != 1:
        _send_reply(client, 7)
        return None
    atyp = request[3]
    if atyp == 1:
        target_host = socket.inet_ntoa(_recv_exact(client, 4))
    elif atyp == 3:
        length = _recv_exact(client, 1)[0]
        if length <= 0:
            _send_reply(client, 8)
            return None
        target_host = _recv_exact(client, length).decode("utf-8", "replace")
    elif atyp == 4:
        target_host = socket.inet_ntop(socket.AF_INET6, _recv_exact(client, 16))
    else:
        _send_reply(client, 8)
        return None
    target_port = struct.unpack(">H", _recv_exact(client, 2))[0]
    if target_port < 1:
        _send_reply(client, 1)
        return None
    try:
        upstream = socket.create_connection((target_host, target_port), timeout=state["connect_timeout"])
    except socket.gaierror:
        _send_reply(client, 4)
        return None
    except OSError:
        _send_reply(client, 5)
        return None
    upstream.settimeout(None)
    try:
        local = upstream.getsockname()
        _send_reply(client, 0, str(local[0]), int(local[1]))
    except Exception:
        _send_reply(client, 0)
    client.settimeout(None)
    return upstream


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
        upstream = _handshake(client, state)
        if upstream is None:
            return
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
        with state["lock"]:
            if state["active"] >= state["max_connections"]:
                state["dropped"] += 1
                try:
                    client.close()
                except OSError:
                    pass
                continue
            state["next_connection"] += 1
            connection_id = "%s-%d" % (state["id"], state["next_connection"])
            state["active"] += 1
            state["accepted"] += 1
            state["connections"][connection_id] = {"client": client, "upstream": None}
        threading.Thread(
            target=_handle_client,
            args=(state, connection_id, client),
            daemon=True,
        ).start()


def _summary(state, status="running"):
    with state["lock"]:
        return {
            "ok": True,
            "server_id": state["id"],
            "status": status,
            "listen_host": state["listen_host"],
            "listen_port": state["listen_port"],
            "auth_required": state["auth_required"],
            "username": state.get("username", ""),
            "max_connections": state["max_connections"],
            "accepted": state["accepted"],
            "active": state["active"],
            "failed": state["failed"],
            "dropped": state["dropped"],
            "bytes_up": state["bytes_up"],
            "bytes_down": state["bytes_down"],
            "started_at": state["started_at"],
        }


def _stop_server(runtime, state, servers):
    servers.pop(state["id"], None)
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
    runtime.emit("socksd stopped id=%s" % state["id"])
    return summary


def run(runtime, args):
    args = args or {}
    servers = _servers(runtime)
    op = str(args.get("op") or "start").strip().lower()
    if op in {"list", "status"}:
        server_id = str(args.get("server_id") or args.get("id") or "")
        items = []
        for sid, state in list(servers.items()):
            if server_id and sid != server_id:
                continue
            items.append(_summary(state))
        return {"ok": True, "servers": items}
    if op == "stop":
        server_id = str(args.get("server_id") or args.get("id") or "")
        if not server_id and args.get("port") is not None:
            try:
                wanted_port = _parse_port(args.get("port"), "port")
            except ValueError as exc:
                return {"ok": False, "error": str(exc)}
            for sid, state in list(servers.items()):
                if state["listen_port"] == wanted_port:
                    server_id = sid
                    break
        if not server_id and len(servers) == 1:
            server_id = next(iter(servers))
        state = servers.get(server_id)
        if state is None:
            return {"ok": False, "error": "socksd server not found", "server_id": server_id}
        return _stop_server(runtime, state, servers)
    if op != "start":
        return {"ok": False, "error": "unknown op: %s" % op}

    listen_host = str(args.get("listen_host") or "0.0.0.0").strip() or "0.0.0.0"
    raw_port = args.get("port") if args.get("port") is not None else args.get("listen_port")
    username = str(args.get("username") or "")
    password = str(args.get("password") or "")
    try:
        listen_port = _parse_port(raw_port, "listen port")
        max_connections = max(1, min(int(args.get("max_connections", 256)), 4096))
        connect_timeout = float(args.get("connect_timeout", 10) or 10)
    except (TypeError, ValueError) as exc:
        return {"ok": False, "error": str(exc)}
    if connect_timeout <= 0:
        connect_timeout = 10.0
    connect_timeout = min(connect_timeout, 60.0)
    auth_required = bool(username or password)
    if auth_required and (not username or not password):
        return {"ok": False, "error": "username and password must both be set for SOCKS5 auth"}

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
        return {"ok": False, "error": "listen failed: %s" % exc}

    server_id = "sd_" + secrets.token_hex(6)
    state = {
        "id": server_id,
        "listen_host": listen_host,
        "listen_port": listen_port,
        "auth_required": auth_required,
        "username": username,
        "username_bytes": username.encode("utf-8"),
        "password_bytes": password.encode("utf-8"),
        "connect_timeout": connect_timeout,
        "max_connections": max_connections,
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
        "next_connection": 0,
        "started_at": time.time(),
    }
    state["thread"] = threading.Thread(target=_accept_loop, args=(state,), daemon=True)
    servers[server_id] = state
    state["thread"].start()
    summary = _summary(state)
    runtime.emit("socksd started id=%s listen=%s:%s auth=%s" % (server_id, listen_host, listen_port, auth_required))
    return summary
