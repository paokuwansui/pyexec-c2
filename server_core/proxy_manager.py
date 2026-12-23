from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import ssl
import struct
import threading
import time
from collections import deque
from pathlib import Path

from .config import format_url_host
from .file_store import new_id, now_iso

MAGIC = b"PXS1"
HEADER = struct.Struct(">4sBBHII")
# Larger frames and a multi-megabyte per-stream window avoid the classic
# window/RTT throughput collapse on real WAN links.  The old defaults
# (32 KiB frames / 256 KiB window) were fine on loopback but could stall bulk
# transfers behind per-frame flow-control round trips.
MAX_FRAME = 131072
MAX_FRAME_LIMIT = 1024 * 1024
DEFAULT_WINDOW = 2 * 1024 * 1024
DEFAULT_CONNECTION_WINDOW = 8 * 1024 * 1024
TUNNEL_WRITE_BATCH_BYTES = 1024 * 1024
STREAM_WRITE_BATCH_BYTES = 262144
PROXY_CONFIG_SCHEMA = 2
HANDSHAKE_TIMEOUT = 15.0

F_HELLO = 1
F_HELLO_OK = 2
F_HELLO_ERR = 3
F_PING = 4
F_PONG = 5
F_STREAM_OPEN = 6
F_STREAM_OPEN_OK = 7
F_STREAM_OPEN_ERR = 8
F_DATA = 9
F_WINDOW_UPDATE = 10
F_STREAM_CLOSE = 11
F_STREAM_RST = 12
F_GOAWAY = 13
F_DATAGRAM = 14


def _frame(ftype: int, stream_id: int = 0, payload: bytes = b"") -> bytes:
    return HEADER.pack(MAGIC, ftype, 0, 0, int(stream_id), len(payload)) + payload


def _json_payload(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _deep_merge(base: dict, incoming: dict) -> dict:
    out = dict(base)
    for key, value in (incoming or {}).items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def _as_allowlist(value) -> list[str]:
    if value is None:
        return ["*"]
    if isinstance(value, str):
        items = [item.strip() for item in value.replace("\n", ",").split(",")]
    elif isinstance(value, (list, tuple, set)):
        items = [str(item).strip() for item in value]
    else:
        raise ValueError("allowlist must be a list or comma-separated string")
    items = [item for item in items if item]
    return items or ["*"]


def _validate_allowlist(items: list[str], label: str) -> list[str]:
    validated = []
    for item in items:
        if item == "*":
            validated.append("*")
            continue
        try:
            ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ValueError(f"{label} contains invalid IP/CIDR: {item}") from exc
        validated.append(item)
    return validated


def _port(value, label: str) -> int:
    if isinstance(value, bool) or value is None or value == "":
        raise ValueError(f"{label} must be an integer between 1 and 65535")
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be an integer between 1 and 65535") from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"{label} must be an integer between 1 and 65535")
    return port


def _nonzero_int(value, label: str, low: int, high: int) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{label} must be an integer")
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be an integer") from exc
    if not low <= number <= high:
        raise ValueError(f"{label} must be between {low} and {high}")
    return number


def _nonneg_number(value, label: str, high: float = 86400.0) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{label} must be a number")
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be a number") from exc
    if number < 0 or number > high:
        raise ValueError(f"{label} must be between 0 and {high:g}")
    return number


class ProxyError(RuntimeError):
    pass


class _ServerStream:
    def __init__(self, manager, tunnel, connection_id: str, stream_id: int, host: str, port: int, client_ip: str, client_port: int):
        self.manager = manager
        self.tunnel = tunnel
        self.id = connection_id
        self.sid = int(stream_id)
        self.host = host
        self.port = int(port)
        self.client_ip = client_ip
        self.client_port = int(client_port)
        stream_window = int(manager._config["limits"]["stream_window_bytes"])
        connection_window = int(manager._config["limits"]["connection_window_bytes"])
        self.window = max(16384, min(stream_window, connection_window))
        self.peer_window = self.window
        self.local_window = self.window
        self.max_frame = MAX_FRAME
        self.inbound: asyncio.Queue = asyncio.Queue()
        self.window_event = asyncio.Event()
        self.open_event = asyncio.Event()
        self.open_ok = False
        self.open_error = ""
        self.remote_closed = False
        self.closed = False
        self.started_at = time.time()
        self.last_activity = self.started_at
        self.bytes_up = 0
        self.bytes_down = 0
        self.client_writer = None
        self.client_task = None
        self.writer_task = None
        self.watch_task = None

    def public(self) -> dict:
        return {
            "id": self.id,
            "client": f"{self.client_ip}:{self.client_port}",
            "client_ip": self.client_ip,
            "client_port": self.client_port,
            "target": f"{self.host}:{self.port}",
            "target_host": self.host,
            "target_port": self.port,
            "beacon_id": self.tunnel.beacon_id,
            "tunnel_index": self.tunnel.index,
            "state": "open" if (self.open_ok and not self.closed) else "connecting",
            "opened_at": self.started_at,
            "duration_seconds": round(max(0.0, time.time() - self.started_at), 2),
            "last_activity": self.last_activity,
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
        }

    def on_data(self, payload: bytes) -> None:
        if self.closed or self.remote_closed:
            return
        self.local_window -= len(payload)
        self.last_activity = time.time()
        try:
            self.inbound.put_nowait(payload)
        except Exception:
            pass

    def on_open_ok(self) -> None:
        self.open_ok = True
        self.open_event.set()

    def on_open_error(self, error: str) -> None:
        self.open_error = str(error or "target connect failed")
        self.open_event.set()

    def on_remote_close(self) -> None:
        if self.closed:
            return
        self.remote_closed = True
        self.last_activity = time.time()
        try:
            self.inbound.put_nowait(None)
        except Exception:
            pass

    def on_remote_reset(self) -> None:
        if not self.closed:
            try:
                asyncio.get_running_loop().create_task(self.close(notify=False, rst=True))
            except Exception:
                pass

    async def _writer_loop(self, writer: asyncio.StreamWriter) -> None:
        try:
            while not self.closed:
                item = await self.inbound.get()
                if item is None:
                    break
                if not item:
                    continue
                batch = bytearray(item)
                close_after = False
                # Coalesce queued F_DATA chunks into one socket write and one
                # flow-control credit frame instead of draining/updating per
                # 32 KiB frame.
                while len(batch) < STREAM_WRITE_BATCH_BYTES:
                    try:
                        following = self.inbound.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    if following is None:
                        close_after = True
                        break
                    if following:
                        batch.extend(following)
                amount = len(batch)
                writer.write(batch)
                await writer.drain()
                self.local_window += amount
                self.bytes_down += amount
                self.last_activity = time.time()
                self.manager._add_bytes(0, amount)
                try:
                    await self.tunnel.send(F_WINDOW_UPDATE, self.sid, struct.pack(">I", amount))
                except Exception:
                    break
                if close_after:
                    break
        except Exception:
            pass
        finally:
            await self.close(notify=False)

    async def _watch_loop(self, idle_timeout: float) -> None:
        try:
            while not self.closed:
                await asyncio.sleep(1.0)
                if idle_timeout > 0 and time.time() - self.last_activity > idle_timeout:
                    await self.close(notify=True)
                    return
        except asyncio.CancelledError:
            return

    async def relay(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.client_writer = writer
        self.client_task = asyncio.current_task()
        self.writer_task = asyncio.create_task(self._writer_loop(writer))
        idle = float(self.manager._config["socks"].get("idle_timeout_seconds", 0) or 0)
        if idle > 0:
            self.watch_task = asyncio.create_task(self._watch_loop(idle))
        try:
            while not self.closed and not self.remote_closed:
                if idle > 0 and time.time() - self.last_activity > idle:
                    break
                if self.peer_window <= 0:
                    self.window_event.clear()
                    await self.window_event.wait()
                    continue
                limit = min(self.max_frame, max(1, self.peer_window))
                # Do not wrap every read in wait_for(): that creates/cancels an
                # asyncio timer per chunk.  Idle timeout is handled by the
                # watcher task instead.
                data = await reader.read(limit)
                if not data:
                    break
                self.peer_window -= len(data)
                self.bytes_up += len(data)
                self.last_activity = time.time()
                self.manager._add_bytes(len(data), 0)
                await self.tunnel.send(F_DATA, self.sid, data)
        except asyncio.CancelledError:
            pass
        except Exception:
            pass
        finally:
            await self.close(notify=not self.remote_closed and not self.closed)

    async def close(self, notify: bool = True, rst: bool = False) -> None:
        if self.closed:
            return
        self.closed = True
        if not self.open_event.is_set():
            self.open_event.set()
        current = None
        try:
            current = asyncio.current_task()
        except Exception:
            pass
        for task in (self.writer_task, self.watch_task, self.client_task):
            if task is not None and task is not current:
                task.cancel()
        writer = self.client_writer
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass
        try:
            self.tunnel.streams.pop(self.sid, None)
        except Exception:
            pass
        self.manager._unregister_stream(self)
        if notify and not self.tunnel.closed:
            try:
                await asyncio.wait_for(
                    self.tunnel.send(F_STREAM_RST if rst else F_STREAM_CLOSE, self.sid, b""),
                    timeout=1.0,
                )
            except Exception:
                pass


class _Tunnel:
    def __init__(self, manager, beacon_id: str, session_id: str, index: int, reader, writer, heartbeat: float = 10.0):
        self.manager = manager
        self.beacon_id = beacon_id
        self.session_id = session_id
        self.index = int(index)
        self.reader = reader
        self.writer = writer
        self.streams: dict[str, _ServerStream] = {}
        self.out_q: asyncio.Queue = asyncio.Queue(maxsize=2048)
        self.closed = False
        self.connected_at = time.time()
        self.heartbeat = max(2.0, float(heartbeat or 10.0))
        self.last_pong = time.time()
        self.bytes_in = 0
        self.bytes_out = 0
        self.writer_task = None
        self.reader_task = None

    def public(self) -> dict:
        return {
            "beacon_id": self.beacon_id,
            "session_id": self.session_id,
            "index": self.index,
            "active_streams": len(self.streams),
            "bytes_in": self.bytes_in,
            "bytes_out": self.bytes_out,
            "connected_at": self.connected_at,
        }

    async def send(self, ftype: int, stream_id: int = 0, payload: bytes = b"") -> None:
        if self.closed:
            raise ConnectionError("tunnel closed")
        await self.out_q.put(_frame(ftype, stream_id, payload))

    async def _read_frame(self):
        header = await self.reader.readexactly(HEADER.size)
        magic, ftype, flags, reserved, stream_id, length = HEADER.unpack(header)
        if magic != MAGIC or length > MAX_FRAME_LIMIT:
            raise ConnectionError("invalid tunnel frame")
        payload = await self.reader.readexactly(length) if length else b""
        return ftype, stream_id, payload

    async def _writer_loop(self) -> None:
        try:
            while not self.closed:
                first = await self.out_q.get()
                batch = bytearray(first)
                while len(batch) < TUNNEL_WRITE_BATCH_BYTES:
                    try:
                        batch.extend(self.out_q.get_nowait())
                    except asyncio.QueueEmpty:
                        break
                self.writer.write(batch)
                await self.writer.drain()
                self.bytes_out += len(batch)
        except asyncio.CancelledError:
            pass
        except Exception:
            pass
        finally:
            await self.close(goaway=False)

    async def _dispatch(self, ftype: int, stream_id: str, payload: bytes) -> None:
        if ftype == F_DATA:
            stream = self.streams.get(stream_id)
            if stream is not None:
                self.bytes_in += len(payload)
                stream.on_data(payload)
            return
        if ftype == F_WINDOW_UPDATE:
            stream = self.streams.get(stream_id)
            if stream is not None and len(payload) == 4:
                amount = struct.unpack(">I", payload)[0]
                stream.peer_window = min(stream.window, stream.peer_window + amount)
                stream.window_event.set()
            return
        if ftype == F_STREAM_OPEN_OK:
            stream = self.streams.get(stream_id)
            if stream is not None:
                stream.on_open_ok()
            return
        if ftype == F_STREAM_OPEN_ERR:
            stream = self.streams.get(stream_id)
            if stream is not None:
                try:
                    info = json.loads(payload.decode("utf-8", "replace")) if payload else {}
                except Exception:
                    info = {}
                stream.on_open_error(str(info.get("error") or "target connect failed"))
            return
        if ftype == F_STREAM_CLOSE:
            stream = self.streams.get(stream_id)
            if stream is not None:
                stream.on_remote_close()
            return
        if ftype == F_STREAM_RST:
            stream = self.streams.get(stream_id)
            if stream is not None:
                stream.on_remote_reset()
            return
        if ftype == F_PING:
            try:
                await self.send(F_PONG, 0, payload)
            except Exception:
                pass
            return
        if ftype == F_PONG:
            self.last_pong = time.time()
            return
        if ftype == F_GOAWAY:
            raise ConnectionError("beacon sent goaway")

    async def run(self) -> None:
        self.reader_task = asyncio.current_task()
        self.writer_task = asyncio.create_task(self._writer_loop())
        try:
            while not self.closed:
                try:
                    ftype, stream_id, payload = await asyncio.wait_for(
                        self._read_frame(), timeout=max(30.0, self.heartbeat * 3.0)
                    )
                except asyncio.TimeoutError:
                    raise ConnectionError("tunnel heartbeat timeout")
                await self._dispatch(ftype, stream_id, payload)
        except asyncio.CancelledError:
            pass
        except Exception:
            pass
        finally:
            await self.close(goaway=False)

    async def close(self, goaway: bool = False) -> None:
        if self.closed:
            return
        self.closed = True
        if goaway and self.writer is not None:
            try:
                self.writer.write(_frame(F_GOAWAY, 0, b""))
                await self.writer.drain()
            except Exception:
                pass
        streams = list(self.streams.values())
        for stream in streams:
            await stream.close(notify=False)
        self.streams.clear()
        current = None
        try:
            current = asyncio.current_task()
        except Exception:
            pass
        for task in (self.writer_task, self.reader_task):
            if task is not None and task is not current:
                task.cancel()
        try:
            self.writer.close()
            if current is not self.reader_task:
                await self.writer.wait_closed()
        except Exception:
            pass
        self.manager._unregister_tunnel(self)


class ProxyManager:
    def __init__(self, runtime):
        self.runtime = runtime
        self._lock = threading.RLock()
        self.config_path = runtime.settings.config_dir / "proxy.json"
        self._config = self._load_config()
        if getattr(self, "_config_needs_migration", False) and self.config_path.exists():
            try:
                self._save_config()
            except Exception:
                pass
        if not self._config["socks"].get("password"):
            self._config["socks"]["password"] = secrets.token_urlsafe(18)
            self._save_config()
        self._socks_server = None
        self._tunnel_server = None
        self._running = False
        self._started_at = 0.0
        self._tunnels: dict[tuple[str, int], _Tunnel] = {}
        self._connections: dict[str, _ServerStream] = {}
        self._sessions: dict[str, dict] = {}
        self._beacon_sessions: dict[str, str] = {}
        self._next_stream_id = 1
        self._events: deque = deque(maxlen=500)
        self._metrics = {"total_connections": 0, "bytes_up": 0, "bytes_down": 0}
        self._loop = None

    def _defaults(self) -> dict:
        return {
            "schema": PROXY_CONFIG_SCHEMA,
            "enabled": False,
            "socks": {
                "host": "0.0.0.0",
                "port": 1080,
                "public_host": "",
                "allowlist": ["*"],
                "auth_required": True,
                "username": "socks",
                "password": "",
                "max_connections": 256,
                "idle_timeout_seconds": 0,
            },
            "tunnel": {
                "host": "0.0.0.0",
                "port": 1081,
                "public_host": "",
                "tls_enabled": False,
                "allowlist": ["*"],
                "pool_size_per_beacon": 2,
                "max_tunnels_per_beacon": 8,
                "max_streams_per_tunnel": 512,
                "heartbeat_seconds": 10,
                "handshake_timeout_seconds": 5,
                "idle_timeout_seconds": 60,
            },
            "routing": {"mode": "auto", "default_beacon_id": ""},
            "limits": {
                "stream_window_bytes": DEFAULT_WINDOW,
                "connection_window_bytes": DEFAULT_CONNECTION_WINDOW,
                "connect_timeout_seconds": 10,
            },
        }

    def _load_config(self) -> dict:
        defaults = self._defaults()
        try:
            if self.config_path.exists():
                raw = json.loads(self.config_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    defaults = _deep_merge(defaults, raw)
        except Exception:
            pass
        # Migrate the legacy 256 KiB / 32 KiB flow-control defaults.  Without
        # this migration an upgraded installation keeps the old persisted
        # config and never benefits from the larger window.
        self._config_needs_migration = False
        try:
            raw_schema = int(defaults.get("schema") or 1)
        except (TypeError, ValueError):
            raw_schema = 1
        if raw_schema < PROXY_CONFIG_SCHEMA:
            limits = defaults.setdefault("limits", {})
            try:
                legacy_window = int(limits.get("stream_window_bytes") or 0)
            except (TypeError, ValueError):
                legacy_window = 0
            if legacy_window <= 262144:
                limits["stream_window_bytes"] = DEFAULT_WINDOW
            try:
                legacy_connection = int(limits.get("connection_window_bytes") or 0)
            except (TypeError, ValueError):
                legacy_connection = 0
            if legacy_connection < DEFAULT_CONNECTION_WINDOW:
                limits["connection_window_bytes"] = DEFAULT_CONNECTION_WINDOW
            defaults["schema"] = PROXY_CONFIG_SCHEMA
            self._config_needs_migration = True
        if not str(defaults["socks"].get("username") or "").strip():
            defaults["socks"]["username"] = "socks"
        defaults["socks"]["allowlist"] = _as_allowlist(defaults["socks"].get("allowlist"))
        defaults["tunnel"]["allowlist"] = _as_allowlist(defaults["tunnel"].get("allowlist"))
        return defaults

    def _save_config(self) -> None:
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.config_path.with_suffix(self.config_path.suffix + ".tmp")
        tmp.write_text(json.dumps(self._config, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp, self.config_path)
        try:
            self.config_path.chmod(0o600)
        except OSError:
            pass

    def _event(self, level: str, event: str, **detail) -> None:
        entry = {"time": now_iso(), "level": level, "event": event, **detail}
        with self._lock:
            self._events.append(entry)
        try:
            self.runtime.store.event(event, detail)
        except Exception:
            pass

    def _add_bytes(self, up: int, down: int) -> None:
        with self._lock:
            self._metrics["bytes_up"] += int(up)
            self._metrics["bytes_down"] += int(down)

    def _public_host(self, section: dict) -> str:
        host = str(section.get("public_host") or "").strip()
        if host and host not in {"0.0.0.0", "::"}:
            return host
        fallback = str(self.runtime.settings.payload_public_host or self.runtime.settings.host or "").strip()
        if fallback and fallback not in {"0.0.0.0", "::"}:
            return fallback
        try:
            from .listener_manager import detect_local_ip
            detected = detect_local_ip()
            if detected:
                return detected
        except Exception:
            pass
        return "127.0.0.1"

    def _validate_config(self, cfg: dict) -> None:
        socks = cfg["socks"]
        tunnel = cfg["tunnel"]
        routing = cfg["routing"]
        limits = cfg["limits"]
        if not str(socks.get("host") or "").strip():
            raise ValueError("SOCKS listener host is required")
        if not str(tunnel.get("host") or "").strip():
            raise ValueError("tunnel listener host is required")
        socks_port = _port(socks.get("port"), "SOCKS port")
        tunnel_port = _port(tunnel.get("port"), "tunnel port")
        if socks_port == tunnel_port:
            raise ValueError("SOCKS port and tunnel port must be different")
        reserved = {int(getattr(self.runtime.settings, "port", 0) or 0)}
        try:
            if getattr(self.runtime, "data_plane", None) is not None:
                reserved.add(int(self.runtime.data_plane._config.get("port") or 0))
        except Exception:
            pass
        if socks_port in reserved:
            raise ValueError(f"SOCKS port {socks_port} conflicts with an existing server listener")
        if tunnel_port in reserved:
            raise ValueError(f"tunnel port {tunnel_port} conflicts with an existing server listener")
        socks["port"] = socks_port
        tunnel["port"] = tunnel_port
        username = str(socks.get("username") or "").strip()
        if not username:
            raise ValueError("proxy username is required")
        socks["username"] = username
        password = str(socks.get("password") or "")
        if bool(socks.get("auth_required", True)) and not password:
            raise ValueError("proxy password is required when authentication is enabled")
        socks["password"] = password
        socks["auth_required"] = bool(socks.get("auth_required", True))
        socks["allowlist"] = _validate_allowlist(_as_allowlist(socks.get("allowlist")), "SOCKS allowlist")
        tunnel["allowlist"] = _validate_allowlist(_as_allowlist(tunnel.get("allowlist")), "tunnel allowlist")
        socks["max_connections"] = _nonzero_int(socks.get("max_connections"), "max_connections", 1, 65535)
        socks["idle_timeout_seconds"] = _nonneg_number(socks.get("idle_timeout_seconds"), "idle_timeout_seconds", 86400.0)
        tunnel["tls_enabled"] = bool(tunnel.get("tls_enabled", False))
        tunnel["pool_size_per_beacon"] = _nonzero_int(tunnel.get("pool_size_per_beacon"), "pool_size_per_beacon", 1, 8)
        tunnel["max_tunnels_per_beacon"] = _nonzero_int(tunnel.get("max_tunnels_per_beacon"), "max_tunnels_per_beacon", 1, 8)
        if tunnel["max_tunnels_per_beacon"] < tunnel["pool_size_per_beacon"]:
            tunnel["max_tunnels_per_beacon"] = tunnel["pool_size_per_beacon"]
        tunnel["max_streams_per_tunnel"] = _nonzero_int(tunnel.get("max_streams_per_tunnel"), "max_streams_per_tunnel", 1, 4096)
        tunnel["heartbeat_seconds"] = _nonzero_int(tunnel.get("heartbeat_seconds"), "heartbeat_seconds", 2, 300)
        tunnel["handshake_timeout_seconds"] = _nonzero_int(tunnel.get("handshake_timeout_seconds"), "handshake_timeout_seconds", 1, 60)
        tunnel["idle_timeout_seconds"] = _nonzero_int(tunnel.get("idle_timeout_seconds"), "tunnel_idle_timeout_seconds", 1, 3600)
        mode = str(routing.get("mode") or "auto").strip().lower()
        if mode not in {"auto", "fixed"}:
            raise ValueError("routing mode must be auto or fixed")
        routing["mode"] = mode
        routing["default_beacon_id"] = str(routing.get("default_beacon_id") or "").strip()
        if mode == "fixed" and not routing["default_beacon_id"]:
            raise ValueError("fixed routing mode requires default_beacon_id")
        limits["stream_window_bytes"] = _nonzero_int(limits.get("stream_window_bytes"), "stream_window_bytes", 16384, 16 * 1024 * 1024)
        limits["connection_window_bytes"] = _nonzero_int(limits.get("connection_window_bytes"), "connection_window_bytes", 65536, 64 * 1024 * 1024)
        limits["connect_timeout_seconds"] = _nonzero_int(limits.get("connect_timeout_seconds"), "connect_timeout_seconds", 1, 120)

    def update_config(self, incoming: dict) -> dict:
        if not isinstance(incoming, dict):
            raise ValueError("config must be an object")
        with self._lock:
            merged = _deep_merge(self._config, incoming)
            # Allow top-level or nested enabled flag.
            if "enabled" in incoming:
                merged["enabled"] = bool(incoming.get("enabled"))
            self._validate_config(merged)
            self._config = merged
            self._save_config()
        return self.get()

    def reset_password(self, password: str | None = None) -> dict:
        value = str(password or "").strip()
        if not value:
            value = secrets.token_urlsafe(18)
        with self._lock:
            self._config["socks"]["password"] = value
            self._validate_config(self._config)
            self._save_config()
        self._event("info", "proxy.password_reset", username=self._config["socks"]["username"])
        return self.get()

    def select_beacon(self, mode: str | None = None, beacon_id: str | None = None) -> dict:
        with self._lock:
            next_mode = str(mode or self._config["routing"].get("mode") or "auto").strip().lower()
            if next_mode not in {"auto", "fixed"}:
                raise ValueError("routing mode must be auto or fixed")
            next_id = str(beacon_id if beacon_id is not None else self._config["routing"].get("default_beacon_id") or "").strip()
            if next_mode == "fixed" and not next_id:
                raise ValueError("fixed routing mode requires a beacon id")
            self._config["routing"] = {"mode": next_mode, "default_beacon_id": next_id}
            self._save_config()
        self._event("info", "proxy.beacon_selected", mode=next_mode, beacon_id=next_id)
        return self.get()

    def _beacon_records(self, include_stashed: bool = False) -> list[dict]:
        try:
            records = list(self.runtime.list_beacons())
        except Exception:
            return []
        if include_stashed:
            return records
        return [item for item in records if not item.get("stashed")]

    def _beacon_snapshot(self, item: dict) -> dict:
        beacon_id = str(item.get("id") or "")
        tunnels = [t for t in self._tunnels.values() if t.beacon_id == beacon_id and not t.closed]
        conns = [s for s in self._connections.values() if s.tunnel.beacon_id == beacon_id and not s.closed]
        session_id = self._beacon_sessions.get(beacon_id, "")
        session = self._sessions.get(session_id, {}) if session_id else {}
        task_id = str(session.get("task_id") or "")
        task_status = ""
        if task_id:
            try:
                task_status = str(self.runtime.tasks.get_task(task_id).get("status") or "")
            except Exception:
                task_status = ""
        return {
            "id": beacon_id,
            "hostname": item.get("hostname") or "",
            "username": item.get("username") or "",
            "remote_ip": item.get("remote_ip") or item.get("client_ip") or "",
            "platform": item.get("platform") or "",
            "protocol": item.get("protocol") or "",
            "status": item.get("status") or "offline",
            "online": item.get("status") == "online",
            "stashed": bool(item.get("stashed")),
            "connected": bool(tunnels),
            "tunnels": len(tunnels),
            "active_connections": len(conns),
            "task_id": task_id,
            "task_status": task_status,
            "session_id": session_id,
            "bytes_in": sum(t.bytes_in for t in tunnels),
            "bytes_out": sum(t.bytes_out for t in tunnels),
            "tunnel_details": [
                {
                    "index": t.index,
                    "active_streams": len(t.streams),
                    "bytes_in": t.bytes_in,
                    "bytes_out": t.bytes_out,
                    "connected_at": t.connected_at,
                }
                for t in sorted(tunnels, key=lambda x: x.index)
            ],
        }

    def get(self, include_stashed: bool = False) -> dict:
        with self._lock:
            cfg = json.loads(json.dumps(self._config))
            tunnels = [t for t in self._tunnels.values() if not t.closed]
            connections = [s.public() for s in self._connections.values() if not s.closed]
            metrics = {
                "active_connections": len(connections),
                "active_tunnels": len(tunnels),
                "connected_beacons": len({t.beacon_id for t in tunnels}),
                "total_connections": int(self._metrics["total_connections"]),
                "bytes_up": int(self._metrics["bytes_up"]),
                "bytes_down": int(self._metrics["bytes_down"]),
            }
            events = list(self._events)[-200:]
            socks_host = self._public_host(cfg["socks"])
            tunnel_host = self._public_host(cfg["tunnel"])
            socks_public_url = f"socks5://{format_url_host(socks_host)}:{cfg['socks']['port']}"
            tunnel_scheme = "tls" if cfg["tunnel"].get("tls_enabled") else "tcp"
            tunnel_public_url = f"{tunnel_scheme}://{format_url_host(tunnel_host)}:{cfg['tunnel']['port']}"
            result = {
                "schema": int(self._config.get("schema") or PROXY_CONFIG_SCHEMA),
                "running": bool(self._running),
                "enabled": bool(cfg.get("enabled", False)),
                "started_at": self._started_at,
                "config": cfg,
                "socks": {
                    **cfg["socks"],
                    "public_host_resolved": socks_host,
                    "public_url": socks_public_url,
                    "password_set": bool(cfg["socks"].get("password")),
                    "password": cfg["socks"].get("password", ""),
                },
                "tunnel": {
                    **cfg["tunnel"],
                    "public_host_resolved": tunnel_host,
                    "public_url": tunnel_public_url,
                },
                "routing": cfg["routing"],
                "limits": cfg["limits"],
                "metrics": metrics,
                "connections": connections,
                "beacons": [self._beacon_snapshot(item) for item in self._beacon_records(include_stashed=include_stashed)],
                "events": events,
            }
            # `proxy.get` intentionally returns the full password for both
            # Human and AI/API callers as requested by the operator.
            result["password"] = cfg["socks"].get("password", "")
            return result

    def logs(self, limit: int = 200) -> list[dict]:
        with self._lock:
            return list(self._events)[-max(1, min(int(limit or 200), 500)):]

    def clear_logs(self) -> dict:
        with self._lock:
            cleared = len(self._events)
            self._events.clear()
        return {"cleared": cleared}

    def _is_running(self) -> bool:
        return bool(self._running and self._socks_server is not None and self._tunnel_server is not None)

    def _tls_server_context(self) -> ssl.SSLContext | None:
        if not self._config["tunnel"].get("tls_enabled"):
            return None
        cert = self.runtime.settings.config_dir / "server.crt"
        key = self.runtime.settings.config_dir / "server.key"
        if not cert.is_file() or not key.is_file():
            raise ProxyError("tunnel TLS enabled but config/server.crt or config/server.key is missing")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        return context

    def _tls_ca_pem(self) -> str:
        for name in ("ca.crt", "server.crt"):
            path = self.runtime.settings.config_dir / name
            try:
                if path.is_file():
                    return path.read_text(encoding="utf-8")
            except Exception:
                continue
        return ""

    async def start(self) -> dict:
        if self._is_running():
            with self._lock:
                self._config["enabled"] = True
                self._save_config()
            return self.get()
        with self._lock:
            cfg = json.loads(json.dumps(self._config))
        self._validate_config(cfg)
        tls_ctx = self._tls_server_context()
        tunnel_srv = await asyncio.start_server(
            self._handle_tunnel_client,
            cfg["tunnel"]["host"],
            int(cfg["tunnel"]["port"]),
            ssl=tls_ctx,
            reuse_address=True,
            limit=MAX_FRAME_LIMIT,
        )
        try:
            socks_srv = await asyncio.start_server(
                self._handle_socks_client,
                cfg["socks"]["host"],
                int(cfg["socks"]["port"]),
                reuse_address=True,
                limit=MAX_FRAME_LIMIT,
            )
        except Exception:
            tunnel_srv.close()
            await tunnel_srv.wait_closed()
            raise
        with self._lock:
            self._socks_server = socks_srv
            self._tunnel_server = tunnel_srv
            self._config["enabled"] = True
            self._save_config()
            self._running = True
            self._started_at = time.time()
            self._loop = asyncio.get_running_loop()
        self._event(
            "info",
            "proxy.started",
            socks_port=int(cfg["socks"]["port"]),
            tunnel_port=int(cfg["tunnel"]["port"]),
        )
        return self.get()

    async def stop(self, persist_disabled: bool = True) -> dict:
        with self._lock:
            self._running = False
            servers = (self._socks_server, self._tunnel_server)
            self._socks_server = None
            self._tunnel_server = None
            tunnels = list(self._tunnels.values())
            sessions = list(self._sessions.values())
            sessions_by_beacon = dict(self._beacon_sessions)
            self._tunnels.clear()
            self._connections.clear()
            self._sessions.clear()
            self._beacon_sessions.clear()
            if persist_disabled:
                self._config["enabled"] = False
                self._save_config()
        for server in servers:
            if server is not None:
                try:
                    server.close()
                except Exception:
                    pass
        for server in servers:
            if server is not None:
                try:
                    await server.wait_closed()
                except Exception:
                    pass
        for tunnel in tunnels:
            try:
                await tunnel.close(goaway=True)
            except Exception:
                pass
        for session in sessions:
            task_id = str(session.get("task_id") or "")
            if task_id:
                try:
                    self.runtime.tasks.cancel_task(task_id)
                except Exception:
                    pass
        if tunnels or sessions_by_beacon or persist_disabled:
            self._event("info", "proxy.stopped", connections=len(self._connections))
        return self.get()

    def _allowed(self, peer_ip: str, allowlist: list[str]) -> bool:
        if "*" in allowlist:
            return True
        try:
            addr = ipaddress.ip_address(peer_ip)
        except ValueError:
            return False
        for item in allowlist:
            try:
                if addr in ipaddress.ip_network(item, strict=False):
                    return True
            except ValueError:
                continue
        return False

    async def _handle_tunnel_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        peer = writer.get_extra_info("peername") or ("", 0)
        peer_ip = str(peer[0])
        cfg = self.get()["config"]
        if not self._allowed(peer_ip, cfg["tunnel"]["allowlist"]):
            self._event("warning", "proxy.tunnel_rejected", peer=peer_ip, reason="allowlist")
            try:
                writer.close()
            except Exception:
                pass
            return
        try:
            header = await asyncio.wait_for(reader.readexactly(HEADER.size), timeout=float(cfg["tunnel"]["handshake_timeout_seconds"]))
            magic, ftype, flags, reserved, stream_id, length = HEADER.unpack(header)
            if magic != MAGIC or ftype != F_HELLO or length > 64 * 1024:
                raise ProxyError("invalid tunnel handshake")
            payload = await asyncio.wait_for(reader.readexactly(length), timeout=float(cfg["tunnel"]["handshake_timeout_seconds"])) if length else b""
            info = json.loads(payload.decode("utf-8"))
            session_id = str(info.get("session_id") or "")
            beacon_id = str(info.get("beacon_id") or "")
            index = int(info.get("tunnel_index", 0))
            nonce = str(info.get("nonce") or "")
            auth = str(info.get("auth") or "")
            with self._lock:
                session = dict(self._sessions.get(session_id) or {})
            if not session:
                raise ProxyError("unknown tunnel session")
            if str(session.get("beacon_id") or "") != beacon_id:
                raise ProxyError("beacon mismatch")
            if index < 0 or index >= int(session.get("pool_size") or 1):
                raise ProxyError("invalid tunnel index")
            if len(nonce) < 16 or nonce in session.get("nonces", set()):
                raise ProxyError("invalid or replayed nonce")
            expected = hmac.new(
                str(session.get("secret") or "").encode("utf-8"),
                f"{beacon_id}:{session_id}:{index}:{nonce}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            if not hmac.compare_digest(expected, auth):
                raise ProxyError("tunnel authentication failed")
            old = self._tunnels.get((beacon_id, index))
            if old is not None and not old.closed:
                await old.close(goaway=True)
            with self._lock:
                session = self._sessions.get(session_id)
                if not session:
                    raise ProxyError("tunnel session expired")
                session.setdefault("nonces", set()).add(nonce)
                session.setdefault("indices", set()).add(index)
                tunnel = _Tunnel(self, beacon_id, session_id, index, reader, writer, heartbeat=float(cfg["tunnel"]["heartbeat_seconds"]))
                self._tunnels[(beacon_id, index)] = tunnel
            effective_window = max(16384, min(
                int(cfg["limits"]["stream_window_bytes"]),
                int(cfg["limits"]["connection_window_bytes"]),
            ))
            hello_ok = _json_payload({
                "v": 1,
                "heartbeat": int(cfg["tunnel"]["heartbeat_seconds"]),
                "window": effective_window,
                "max_frame": MAX_FRAME,
                "max_streams": int(cfg["tunnel"]["max_streams_per_tunnel"]),
            })
            writer.write(_frame(F_HELLO_OK, 0, hello_ok))
            await writer.drain()
            self._event("info", "proxy.tunnel_connected", beacon_id=beacon_id, index=index, peer=peer_ip)
            await tunnel.run()
        except Exception as exc:
            self._event("warning", "proxy.tunnel_rejected", peer=peer_ip, reason=str(exc)[:200])
            try:
                writer.write(_frame(F_HELLO_ERR, 0, _json_payload({"error": str(exc)[:200]})))
                await writer.drain()
            except Exception:
                pass
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def _unregister_tunnel(self, tunnel: _Tunnel) -> None:
        with self._lock:
            current = self._tunnels.get((tunnel.beacon_id, tunnel.index))
            if current is tunnel:
                self._tunnels.pop((tunnel.beacon_id, tunnel.index), None)
                self._event("info", "proxy.tunnel_disconnected", beacon_id=tunnel.beacon_id, index=tunnel.index)
            session = self._sessions.get(tunnel.session_id)
            if session:
                session.setdefault("indices", set()).discard(tunnel.index)

    def _unregister_stream(self, stream: _ServerStream) -> None:
        with self._lock:
            if self._connections.get(stream.id) is stream:
                self._connections.pop(stream.id, None)

    def _pick_tunnel(self, hint: str = "") -> tuple[_Tunnel | None, int, str]:
        cfg = self._config
        with self._lock:
            alive = [t for t in self._tunnels.values() if not t.closed]
            max_streams = int(cfg["tunnel"]["max_streams_per_tunnel"])
            if hint:
                target_id = str(hint).strip()
                if target_id not in {t.beacon_id for t in alive}:
                    for item in self._beacon_records(include_stashed=True):
                        if str(item.get("hostname") or "") == target_id or str(item.get("id") or "") == target_id:
                            target_id = str(item.get("id") or "")
                            break
                matching = [t for t in alive if t.beacon_id == target_id]
                if not matching:
                    return None, 0x05, f"beacon tunnel not available: {hint}"
            elif str(cfg["routing"].get("mode") or "auto") == "fixed" and cfg["routing"].get("default_beacon_id"):
                target_id = str(cfg["routing"]["default_beacon_id"])
                matching = [t for t in alive if t.beacon_id == target_id]
                if not matching:
                    return None, 0x05, f"default beacon tunnel not available: {target_id}"
            else:
                groups: dict[str, list[_Tunnel]] = {}
                for tunnel in alive:
                    groups.setdefault(tunnel.beacon_id, []).append(tunnel)
                if not groups:
                    return None, 0x05, "no online beacon tunnel"
                beacon_id = min(groups, key=lambda key: sum(len(t.streams) for t in groups[key]))
                matching = groups[beacon_id]
            available = [t for t in matching if len(t.streams) < max_streams]
            if not available:
                return None, 0x01, "beacon tunnel stream limit reached"
            available.sort(key=lambda t: (len(t.streams), t.index))
            return available[0], 0x00, ""

    async def _open_stream(self, tunnel: _Tunnel, host: str, port: int, client_ip: str, client_port: int) -> tuple[_ServerStream | None, int, str]:
        with self._lock:
            stream_id = int(self._next_stream_id)
            self._next_stream_id += 2
            connection_id = f"pxs_{stream_id:08x}"
            self._metrics["total_connections"] += 1
        stream = _ServerStream(self, tunnel, connection_id, stream_id, host, port, client_ip, client_port)
        tunnel.streams[stream_id] = stream
        with self._lock:
            self._connections[connection_id] = stream
        try:
            await tunnel.send(F_STREAM_OPEN, stream_id, _json_payload({"host": host, "port": int(port)}))
            timeout = float(self._config["limits"]["connect_timeout_seconds"])
            await asyncio.wait_for(stream.open_event.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            await stream.close(notify=True, rst=True)
            return None, 0x04, "beacon target connect timeout"
        except Exception as exc:
            await stream.close(notify=False)
            return None, 0x01, str(exc) or "stream open failed"
        if not stream.open_ok:
            error = stream.open_error or "target connect failed"
            await stream.close(notify=False)
            return None, 0x05, error
        return stream, 0x00, ""

    async def _read_exact(self, reader: asyncio.StreamReader, size: int) -> bytes:
        return await asyncio.wait_for(reader.readexactly(size), timeout=HANDSHAKE_TIMEOUT)

    @staticmethod
    async def _socks_reply(writer: asyncio.StreamWriter, code: int = 0) -> None:
        writer.write(bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0]))
        await writer.drain()

    async def _handle_socks_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            sock = writer.get_extra_info("socket")
            if sock is not None:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except Exception:
            pass
        peer = writer.get_extra_info("peername") or ("", 0)
        peer_ip = str(peer[0])
        peer_port = int(peer[1]) if len(peer) > 1 else 0
        cfg = self.get()["config"]
        if not self._allowed(peer_ip, cfg["socks"]["allowlist"]):
            self._event("warning", "proxy.socks_rejected", peer=peer_ip, reason="allowlist")
            try:
                writer.close()
            except Exception:
                pass
            return
        if len(self._connections) >= int(cfg["socks"]["max_connections"]):
            self._event("warning", "proxy.socks_rejected", peer=peer_ip, reason="max_connections")
            try:
                writer.close()
            except Exception:
                pass
            return
        try:
            ver, nmethods = await self._read_exact(reader, 2)
            if ver != 5:
                return
            methods = await self._read_exact(reader, nmethods)
            auth_required = bool(cfg["socks"].get("auth_required", True))
            beacon_hint = ""
            if auth_required:
                if 2 not in methods:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    return
                writer.write(b"\x05\x02")
                await writer.drain()
                aver, ulen = await self._read_exact(reader, 2)
                if aver != 1:
                    return
                username = (await self._read_exact(reader, ulen)).decode("utf-8", "replace")
                plen = (await self._read_exact(reader, 1))[0]
                password = (await self._read_exact(reader, plen)).decode("utf-8", "replace")
                supplied_user, sep, hint = username.partition(":")
                ok = hmac.compare_digest(supplied_user, str(cfg["socks"]["username"])) and hmac.compare_digest(password, str(cfg["socks"]["password"]))
                if not ok:
                    writer.write(b"\x01\x01")
                    await writer.drain()
                    self._event("warning", "proxy.socks_auth_failed", peer=peer_ip)
                    return
                writer.write(b"\x01\x00")
                await writer.drain()
                beacon_hint = hint if sep else ""
            else:
                if 0 not in methods:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    return
                writer.write(b"\x05\x00")
                await writer.drain()
            req = await self._read_exact(reader, 4)
            if req[0] != 5:
                return
            if req[1] != 1:
                await self._socks_reply(writer, 0x07)
                return
            atyp = req[3]
            if atyp == 1:
                host = socket.inet_ntoa(await self._read_exact(reader, 4))
            elif atyp == 3:
                length = (await self._read_exact(reader, 1))[0]
                host = (await self._read_exact(reader, length)).decode("utf-8", "replace")
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, await self._read_exact(reader, 16))
            else:
                await self._socks_reply(writer, 0x08)
                return
            port = struct.unpack(">H", await self._read_exact(reader, 2))[0]
            tunnel, code, reason = self._pick_tunnel(beacon_hint)
            if tunnel is None:
                self._event("warning", "proxy.socks_route_failed", peer=peer_ip, target=f"{host}:{port}", reason=reason)
                await self._socks_reply(writer, code or 0x01)
                return
            stream, code, reason = await self._open_stream(tunnel, host, port, peer_ip, peer_port)
            if stream is None:
                self._event("warning", "proxy.socks_open_failed", peer=peer_ip, target=f"{host}:{port}", beacon_id=tunnel.beacon_id, reason=reason)
                await self._socks_reply(writer, code or 0x05)
                return
            await self._socks_reply(writer, 0x00)
            self._event("info", "proxy.connection_opened", connection_id=stream.id, client=peer_ip, target=f"{host}:{port}", beacon_id=tunnel.beacon_id)
            await stream.relay(reader, writer)
        except (asyncio.IncompleteReadError, ConnectionError, OSError, asyncio.TimeoutError, asyncio.CancelledError):
            pass
        except Exception as exc:
            self._event("warning", "proxy.socks_error", peer=peer_ip, reason=str(exc)[:200])
        finally:
            try:
                writer.close()
            except Exception:
                pass

    def start_beacon_session(self, beacon_id: str) -> dict:
        beacon_id = str(beacon_id or "").strip()
        if not beacon_id:
            raise ValueError("beacon_id is required")
        if not self._is_running():
            raise ProxyError("代理未启动，请先在代理管理界面启动代理")
        beacon = self.runtime.get_beacon(beacon_id)
        if beacon.get("status") != "online":
            raise ProxyError("Beacon 不在线，无法启动 SOCKS 反向隧道")
        with self._lock:
            existing_sid = self._beacon_sessions.get(beacon_id)
            existing = self._sessions.get(existing_sid, {}) if existing_sid else {}
            existing_tunnels = [t for t in self._tunnels.values() if t.beacon_id == beacon_id and not t.closed]
            if existing and existing_tunnels:
                try:
                    task = self.runtime.tasks.get_task(existing.get("task_id"))
                except Exception:
                    task = None
                return self._session_public(existing, task=task, reused=True)
            if existing_sid:
                self._drop_beacon_session(beacon_id, cancel_task=True)
            cfg = self._config
            session_id = "pxs_" + secrets.token_hex(12)
            secret = secrets.token_hex(32)
            tunnel_host = self._public_host(cfg["tunnel"])
            pool_size = int(cfg["tunnel"]["pool_size_per_beacon"])
            task_args = {
                "beacon_id": beacon_id,
                "session_id": session_id,
                "secret": secret,
                "tunnel_host": tunnel_host,
                "tunnel_port": int(cfg["tunnel"]["port"]),
                "tls_enabled": bool(cfg["tunnel"].get("tls_enabled", False)),
                "ca_pem": self._tls_ca_pem() if cfg["tunnel"].get("tls_enabled", False) else "",
                "pool_size": pool_size,
                "heartbeat_seconds": int(cfg["tunnel"]["heartbeat_seconds"]),
                "initial_window": max(16384, min(
                    int(cfg["limits"]["stream_window_bytes"]),
                    int(cfg["limits"]["connection_window_bytes"]),
                )),
                "max_frame": MAX_FRAME,
                "connect_timeout": int(cfg["limits"]["connect_timeout_seconds"]),
            }
            session = {
                "session_id": session_id,
                "beacon_id": beacon_id,
                "secret": secret,
                "pool_size": pool_size,
                "task_id": "",
                "nonces": set(),
                "indices": set(),
                "created_at": now_iso(),
            }
            self._sessions[session_id] = session
            self._beacon_sessions[beacon_id] = session_id
        try:
            task = self.runtime.tasks.create_task(
                beacon_id,
                plugin="socks",
                args=task_args,
                risk="R3",
                display="SOCKS 反向隧道",
            )
        except Exception:
            with self._lock:
                self._sessions.pop(session_id, None)
                if self._beacon_sessions.get(beacon_id) == session_id:
                    self._beacon_sessions.pop(beacon_id, None)
            raise
        with self._lock:
            session["task_id"] = task["id"]
        self._event("info", "proxy.beacon_tunnel_started", beacon_id=beacon_id, session_id=session_id, task_id=task["id"], pool_size=pool_size)
        return self._session_public(session, task=task, reused=False)

    def _session_public(self, session: dict, task: dict | None = None, reused: bool = False) -> dict:
        beacon_id = str(session.get("beacon_id") or "")
        cfg = self._config
        tunnel_host = self._public_host(cfg["tunnel"])
        return {
            "beacon_id": beacon_id,
            "session_id": session.get("session_id", ""),
            "task": task,
            "task_id": session.get("task_id", ""),
            "tunnel_host": tunnel_host,
            "tunnel_port": int(cfg["tunnel"]["port"]),
            "tunnel_public_url": f"{'tls' if cfg['tunnel'].get('tls_enabled') else 'tcp'}://{format_url_host(tunnel_host)}:{int(cfg['tunnel']['port'])}",
            "pool_size": int(session.get("pool_size") or 1),
            "reused": bool(reused),
        }

    def _drop_beacon_session(self, beacon_id: str, cancel_task: bool = False) -> int:
        with self._lock:
            session_id = self._beacon_sessions.pop(beacon_id, "")
            session = self._sessions.pop(session_id, {}) if session_id else {}
            tunnels = [t for k, t in list(self._tunnels.items()) if t.beacon_id == beacon_id]
            for key, tunnel in list(self._tunnels.items()):
                if tunnel.beacon_id == beacon_id:
                    self._tunnels.pop(key, None)
        for tunnel in tunnels:
            try:
                asyncio.get_running_loop().create_task(tunnel.close(goaway=True))
            except Exception:
                pass
        cancelled = 0
        if cancel_task and session.get("task_id"):
            try:
                res = self.runtime.tasks.cancel_task(str(session["task_id"]))
                if not res.get("idempotent"):
                    cancelled += 1
            except Exception:
                pass
        return cancelled

    def stop_beacon_session(self, beacon_id: str) -> dict:
        beacon_id = str(beacon_id or "").strip()
        if not beacon_id:
            raise ValueError("beacon_id is required")
        cancelled = self._drop_beacon_session(beacon_id, cancel_task=True)
        self._event("info", "proxy.beacon_tunnel_stopped", beacon_id=beacon_id)
        return {"beacon_id": beacon_id, "stopped": True, "cancelled_tasks": cancelled}

    def beacon_status(self, beacon_id: str) -> dict:
        beacon_id = str(beacon_id or "").strip()
        if not beacon_id:
            raise ValueError("beacon_id is required")
        records = {str(item.get("id")): item for item in self._beacon_records(include_stashed=True)}
        item = records.get(beacon_id) or {"id": beacon_id, "status": "offline"}
        snapshot = self._beacon_snapshot(item)
        with self._lock:
            conns = [s.public() for s in self._connections.values() if s.tunnel.beacon_id == beacon_id and not s.closed]
        snapshot["connections"] = conns
        return snapshot

    def close_connection(self, connection_id: str) -> dict:
        cid = str(connection_id or "").strip()
        if not cid:
            raise ValueError("connection_id is required")
        with self._lock:
            stream = self._connections.get(cid)
        if stream is None:
            return {"closed": False, "connection_id": cid}
        try:
            asyncio.get_running_loop().create_task(stream.close(notify=True, rst=True))
            closed = True
        except Exception:
            closed = False
        self._event("info", "proxy.connection_closed", connection_id=cid)
        return {"closed": closed, "connection_id": cid}

    def close_all_connections(self, beacon_id: str = "") -> dict:
        filter_id = str(beacon_id or "").strip()
        with self._lock:
            targets = [
                stream for stream in self._connections.values()
                if not stream.closed and (not filter_id or stream.tunnel.beacon_id == filter_id)
            ]
        for stream in targets:
            try:
                asyncio.get_running_loop().create_task(stream.close(notify=True, rst=True))
            except Exception:
                pass
        self._event("info", "proxy.connections_closed_all", count=len(targets), beacon_id=filter_id)
        return {"closed": len(targets), "beacon_id": filter_id}
