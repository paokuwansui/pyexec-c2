from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from pathlib import Path

import uvicorn

from .config import format_url_host


class DataPlaneError(RuntimeError):
    pass


class DataPlaneManager:
    """Control-plane managed listener for /p, /u and /d."""

    def __init__(self, runtime):
        self.runtime = runtime
        self.root = runtime.settings.runtime_dir / "data_plane"
        self.config_path = self.root / "service.json"
        self._lock = threading.RLock()
        self._server = None
        self._thread = None
        self._status = "stopped"
        self._error = ""
        self._config = self._load_config()

    def _load_config(self) -> dict:
        defaults = {
            "enabled": False,
            "host": str(self.runtime.settings.payload_host or "0.0.0.0"),
            "port": int(self.runtime.settings.payload_port or 61325),
            "public_host": str(self.runtime.settings.payload_public_host or ""),
            "tls_enabled": False,
        }
        try:
            value = json.loads(self.config_path.read_text(encoding="utf-8"))
            if isinstance(value, dict):
                defaults.update({key: value[key] for key in defaults if key in value})
        except Exception:
            pass
        return defaults

    def _write_config(self, config: dict) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        try:
            self.root.chmod(0o700)
        except OSError:
            pass
        tmp = self.config_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        tmp.replace(self.config_path)

    def _public_host(self) -> str:
        host = str(self._config.get("public_host") or self.runtime.settings.payload_public_host or self.runtime.settings.host or "127.0.0.1")
        if host in {"0.0.0.0", "::", ""}:
            try:
                from .listener_manager import detect_local_ip
                host = detect_local_ip()
            except Exception:
                host = "127.0.0.1"
        return host

    def _scheme(self) -> str:
        return "https" if bool(self._config.get("tls_enabled", False)) else "http"

    @property
    def base_url(self) -> str:
        return f"{self._scheme()}://{format_url_host(self._public_host())}:{int(self._config.get('port') or 61325)}"

    def _state(self) -> dict:
        host = str(self._config.get("host") or "0.0.0.0")
        port = int(self._config.get("port") or 61325)
        public_host = self._public_host()
        return {
            "enabled": bool(self._config.get("enabled", False)),
            "status": self._status,
            "running": self._server is not None and bool(getattr(self._server, "started", False)),
            "host": host,
            "port": port,
            "public_host": self._config.get("public_host") or "",
            "tls_enabled": bool(self._config.get("tls_enabled", False)),
            "public_url": f"{self._scheme()}://{format_url_host(public_host)}:{port}",
            "error": self._error,
            "routes": ["/p/<payload-token>", "/u/<upload-ticket>/", "/d/<download-ticket>/<folder>/<filename>.file"],
        }

    def get(self) -> dict:
        with self._lock:
            return self._state()

    def _is_alive(self) -> bool:
        return bool(
            self._server is not None
            and getattr(self._server, "started", False)
            and self._thread is not None
            and self._thread.is_alive()
        )

    def ensure_ready(self) -> str:
        with self._lock:
            if self._status != "listening" or not self._is_alive():
                self._status = "error" if self._server is not None else "stopped"
                if self._status == "error":
                    self._error = "数据面监听线程已停止"
                raise DataPlaneError("数据面监听服务未开启，请先在文件管理页面开启监听")
            return self.base_url

    def _validate(self, host: str, port: int) -> tuple[str, int]:
        host = str(host or "").strip()
        if not host:
            raise DataPlaneError("监听网卡不能为空")
        try:
            port = int(port)
        except (TypeError, ValueError):
            raise DataPlaneError("监听端口必须是 1-65535 的整数")
        if port < 1 or port > 65535:
            raise DataPlaneError("监听端口必须是 1-65535 的整数")
        if port == int(self.runtime.settings.port):
            raise DataPlaneError("数据面端口不能与控制面端口相同")
        return host, port

    def _tls_files(self, tls_enabled: bool) -> tuple[Path | None, Path | None]:
        if not tls_enabled:
            return None, None
        cert_path = self.runtime.settings.config_dir / "server.crt"
        key_path = self.runtime.settings.config_dir / "server.key"
        if not cert_path.is_file() or not key_path.is_file():
            raise DataPlaneError("请先生成 HTTPS 证书（监听与载荷页面点击“生成 HTTPS 自签名证书”）")
        return cert_path, key_path

    def _spawn_server(self, host: str, port: int, tls_enabled: bool = False):
        from .payload_server import create_payload_app

        cert_path, key_path = self._tls_files(tls_enabled)
        app = create_payload_app(self.runtime.settings.runtime_dir)
        config = uvicorn.Config(
            app,
            host=host,
            port=port,
            log_level="warning",
            access_log=False,
            server_header=False,
            date_header=False,
            ssl_certfile=str(cert_path) if cert_path else None,
            ssl_keyfile=str(key_path) if key_path else None,
        )
        server = uvicorn.Server(config)
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        thread = threading.Thread(target=server.run, name="data-plane", daemon=True)
        thread.start()
        deadline = time.time() + 8.0
        while time.time() < deadline:
            if getattr(server, "started", False):
                return server, thread
            if not thread.is_alive():
                break
            time.sleep(0.05)
        try:
            server.should_exit = True
        except Exception:
            pass
        raise DataPlaneError("数据面启动失败：端口无法绑定或服务启动超时")

    @staticmethod
    def _stop_server(server, thread) -> None:
        if server is not None:
            server.should_exit = True
        if thread is not None:
            thread.join(timeout=8.0)

    def _start_sync(self, host: str, port: int, public_host: str, tls_enabled: bool | None = None) -> dict:
        host, port = self._validate(host, port)
        public_host = str(public_host or "").strip()
        if public_host and not re.fullmatch(r"[A-Za-z0-9._:\[\]-]{1,253}", public_host):
            raise DataPlaneError("public_host 必须是 IP 或域名")
        if tls_enabled is None:
            tls_enabled = bool(self._config.get("tls_enabled", False))
        tls_enabled = bool(tls_enabled)
        if tls_enabled:
            self._tls_files(True)
        with self._lock:
            old_server = self._server
            old_thread = self._thread
            old_running = old_server is not None and bool(getattr(old_server, "started", False))
            old_host = str(self._config.get("host") or "")
            old_port = int(self._config.get("port") or 0)
            old_tls = bool(self._config.get("tls_enabled", False))
            same_endpoint = old_running and self._is_alive() and old_host == host and old_port == port and old_tls == tls_enabled
            if same_endpoint:
                self._config = {
                    "enabled": True,
                    "host": host,
                    "port": port,
                    "public_host": str(public_host or ""),
                    "tls_enabled": tls_enabled,
                }
                self._write_config(self._config)
                self._status = "listening"
                self._error = ""
                return self._state()
            try:
                new_server, new_thread = self._spawn_server(host, port, tls_enabled)
            except Exception as exc:
                self._error = str(exc)
                if old_running:
                    # Keep the existing listener and its configuration alive.
                    self._status = "listening"
                else:
                    self._status = "error"
                raise DataPlaneError(str(exc)) from exc
            if old_running or old_server is not None:
                self._stop_server(old_server, old_thread)
            self._server = new_server
            self._thread = new_thread
            self._config = {
                "enabled": True,
                "host": host,
                "port": port,
                "public_host": str(public_host or ""),
                "tls_enabled": tls_enabled,
            }
            self._write_config(self._config)
            self._status = "listening"
            self._error = ""
            return self._state()

    def _stop_sync(self, persist_disabled: bool = True) -> dict:
        with self._lock:
            server = self._server
            thread = self._thread
            self._status = "stopping"
            if server is not None:
                server.should_exit = True
            if thread is not None:
                thread.join(timeout=8.0)
            self._server = None
            self._thread = None
            if persist_disabled:
                self._config["enabled"] = False
                self._write_config(self._config)
            self._status = "stopped"
            self._error = ""
            return self._state()

    async def start(self, host: str, port: int, public_host: str = "", tls_enabled: bool | None = None) -> dict:
        return await asyncio.to_thread(self._start_sync, host, port, public_host, tls_enabled)

    async def stop(self, persist_disabled: bool = True) -> dict:
        return await asyncio.to_thread(self._stop_sync, persist_disabled)

    async def apply(self, enabled: bool, host: str, port: int, public_host: str = "", tls_enabled: bool | None = None) -> dict:
        if enabled:
            return await self.start(host, port, public_host, tls_enabled)
        return await self.stop()
