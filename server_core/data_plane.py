from __future__ import annotations

import asyncio
import json
import threading
import time
from pathlib import Path

import uvicorn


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
            host = "127.0.0.1"
        return host

    @property
    def base_url(self) -> str:
        return f"http://{self._public_host()}:{int(self._config.get('port') or 61325)}"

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
            "public_url": f"http://{public_host}:{port}",
            "error": self._error,
            "routes": ["/p/<payload-token>", "/u/<upload-ticket>/", "/d/<download-ticket>/<folder>/<filename>.file"],
        }

    def get(self) -> dict:
        with self._lock:
            return self._state()

    def ensure_ready(self) -> str:
        with self._lock:
            if self._status != "listening" and not (self._server is not None and getattr(self._server, "started", False)):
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

    def _start_sync(self, host: str, port: int, public_host: str) -> dict:
        from .payload_server import create_payload_app

        with self._lock:
            if self._server is not None and getattr(self._server, "started", False):
                # Changing the endpoint requires a clean restart.
                self._stop_sync()
            host, port = self._validate(host, port)
            self._config = {
                "enabled": True,
                "host": host,
                "port": port,
                "public_host": str(public_host or ""),
            }
            self._write_config(self._config)
            self._status = "starting"
            self._error = ""
            app = create_payload_app(self.runtime.settings.runtime_dir)
            config = uvicorn.Config(
                app,
                host=host,
                port=port,
                log_level="warning",
                access_log=False,
                server_header=False,
                date_header=False,
            )
            server = uvicorn.Server(config)
            # The server runs in a worker thread; signal handlers belong to the main process.
            server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
            self._server = server
            self._thread = threading.Thread(target=server.run, name="data-plane", daemon=True)
            self._thread.start()
            deadline = time.time() + 8.0
            while time.time() < deadline:
                if getattr(server, "started", False):
                    self._status = "listening"
                    self._error = ""
                    return self._state()
                if not self._thread.is_alive():
                    break
                time.sleep(0.05)
            self._error = "数据面启动失败：端口无法绑定或服务启动超时"
            self._status = "error"
            try:
                server.should_exit = True
            except Exception:
                pass
            self._server = None
            self._thread = None
            raise DataPlaneError(self._error)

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

    async def start(self, host: str, port: int, public_host: str = "") -> dict:
        return await asyncio.to_thread(self._start_sync, host, port, public_host)

    async def stop(self, persist_disabled: bool = True) -> dict:
        return await asyncio.to_thread(self._stop_sync, persist_disabled)

    async def apply(self, enabled: bool, host: str, port: int, public_host: str = "") -> dict:
        if enabled:
            return await self.start(host, port, public_host)
        return await self.stop()
