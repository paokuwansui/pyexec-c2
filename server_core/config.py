from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path


def format_url_host(host: str) -> str:
    value = str(host or "")
    if ":" in value and not value.startswith("["):
        return f"[{value}]"
    return value


@dataclass(frozen=True)
class Settings:
    workdir: Path
    data_dir: Path
    runtime_dir: Path
    logs_dir: Path
    config_dir: Path
    token_file: Path
    host: str
    port: int
    token: str
    ai_token_file: Path | None = None
    ai_token: str = ""
    ai_approval_token_file: Path | None = None
    ai_approval_token: str = ""
    payload_host: str = "0.0.0.0"
    payload_port: int = 61325
    payload_public_host: str = ""

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @property
    def payload_base_url(self) -> str:
        host = self.payload_public_host or self.host
        if host in {"0.0.0.0", "::", ""}:
            host = "127.0.0.1"
        return f"http://{format_url_host(host)}:{self.payload_port}"


def _secure_tree(root: Path) -> None:
    try:
        root.chmod(0o700)
    except OSError:
        pass
    try:
        for path in root.rglob("*"):
            try:
                path.chmod(0o700 if path.is_dir() else 0o600)
            except OSError:
                continue
    except OSError:
        pass


def _atomic_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def load_settings(workdir: Path | None = None, host: str | None = None, port: int | None = None) -> Settings:
    root = Path.cwd() if workdir is None else Path(workdir).resolve()
    data_dir = root / "data"
    runtime_dir = root / "runtime"
    logs_dir = root / "logs"
    config_dir = root / "config"
    for path in (data_dir, runtime_dir, logs_dir, config_dir):
        path.mkdir(parents=True, exist_ok=True)
        try:
            path.chmod(0o700)
        except OSError:
            pass
    for secure_root in (data_dir, runtime_dir, logs_dir):
        _secure_tree(secure_root)
    def write_secret(path: Path, value: str) -> None:
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(value + "\n", encoding="utf-8")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass

    token_file = data_dir / "server_token.txt"
    ai_token_file = data_dir / "ai_token.txt"
    ai_approval_token_file = data_dir / "ai_approval_token.txt"
    def read_secret(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8").strip()
        except OSError:
            return ""
    # Access tokens are generated fresh on every server startup by default.
    # The explicit opt-in below lets an operator restart the backend for a
    # code upgrade without invalidating already-distributed credentials.
    preserve_existing = os.environ.get("PYEXEC2_PRESERVE_TOKENS", "").strip() == "1"
    token = ""
    ai_token = ""
    ai_approval_token = ""
    if preserve_existing:
        token = read_secret(token_file)
        ai_token = read_secret(ai_token_file)
        ai_approval_token = read_secret(ai_approval_token_file)
    if not (token and ai_token and ai_approval_token and len({token, ai_token, ai_approval_token}) == 3):
        token = secrets.token_urlsafe(32)
        ai_token = secrets.token_urlsafe(32)
        ai_approval_token = secrets.token_urlsafe(32)
    write_secret(token_file, token)
    write_secret(ai_token_file, ai_token)
    write_secret(ai_approval_token_file, ai_approval_token)
    if len({token, ai_token, ai_approval_token}) != 3:
        raise RuntimeError("Human/AI Worker/AI Approval tokens must be non-empty and distinct")
    server_config = config_dir / "server.json"
    cfg = {}
    if server_config.exists():
        try:
            cfg = json.loads(server_config.read_text(encoding="utf-8"))
        except Exception:
            cfg = {}
    cfg.setdefault("host", "0.0.0.0")
    cfg.setdefault("port", 61324)
    cfg.setdefault("payload_host", "0.0.0.0")
    cfg.setdefault("payload_port", 61325)
    cfg.setdefault("payload_public_host", "")
    _atomic_json(server_config, cfg)
    return Settings(
        workdir=root,
        data_dir=data_dir,
        runtime_dir=runtime_dir,
        logs_dir=logs_dir,
        config_dir=config_dir,
        token_file=token_file,
        host=host or os.environ.get("PYEXEC2_HOST", cfg["host"]),
        port=int(port or os.environ.get("PYEXEC2_PORT", cfg["port"])),
        token=token,
        ai_token_file=ai_token_file,
        ai_token=ai_token,
        ai_approval_token_file=ai_approval_token_file,
        ai_approval_token=ai_approval_token,
        payload_host=os.environ.get("PYEXEC2_PAYLOAD_HOST", cfg["payload_host"]),
        payload_port=int(os.environ.get("PYEXEC2_PAYLOAD_PORT", cfg["payload_port"])),
        payload_public_host=os.environ.get("PYEXEC2_PAYLOAD_PUBLIC_HOST", cfg["payload_public_host"]),
    )
