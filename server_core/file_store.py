from __future__ import annotations

import hashlib
import json
import os
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Iterable

from cryptography.fernet import Fernet

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None
    import msvcrt


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def new_id(prefix: str = "") -> str:
    raw = uuid.uuid4().hex
    return f"{prefix}{raw}" if prefix else raw


class FileStore:
    """Small crash-conscious file database.

    JSON files are written through a temporary sibling and atomically replaced.
    The lock is process-local plus an advisory OS file lock where available.
    """

    def __init__(self, data_dir: Path):
        self.root = Path(data_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._at_rest_key_path = self.root / ".at_rest.key"
        if not self._at_rest_key_path.exists():
            self._at_rest_key_path.write_bytes(Fernet.generate_key())
            try:
                self._at_rest_key_path.chmod(0o600)
            except OSError:
                pass
        self._at_rest_fernet = Fernet(self._at_rest_key_path.read_bytes().strip())
        self._ensure_tree()
        try:
            self.root.chmod(0o700)
        except OSError:
            pass

    def _ensure_tree(self) -> None:
        for name in (
            "beacons",
            "listeners",
            "tasks",
            "queues",
            "results",
            "artifacts",
            "plugins",
            "events",
            "approvals",
            "scripts",
            "proxy",
        ):
            path = self.root / name
            path.mkdir(parents=True, exist_ok=True)
            try:
                path.chmod(0o700)
            except OSError:
                pass

    def _safe(self, rel: str | Path) -> Path:
        raw = Path(rel)
        if raw.is_absolute() or ".." in raw.parts:
            raise ValueError("path traversal is not allowed")
        path = (self.root / raw).resolve()
        if self.root.resolve() not in path.parents and path != self.root.resolve():
            raise ValueError("path escapes data directory")
        return path

    def path(self, rel: str | Path) -> Path:
        return self._safe(rel)

    def _lock_path(self, target: Path) -> Path:
        return target.with_name(target.name + ".lock")

    def locked(self, target: Path):
        store = self

        class _Ctx:
            def __enter__(self_inner):
                self_inner.handle = open(store._lock_path(target), "a+b")
                try:
                    store._lock_path(target).chmod(0o600)
                except OSError:
                    pass
                if fcntl is not None:
                    fcntl.flock(self_inner.handle.fileno(), fcntl.LOCK_EX)
                else:  # pragma: no cover
                    self_inner.handle.seek(0)
                    msvcrt.locking(self_inner.handle.fileno(), msvcrt.LK_LOCK, 1)
                return self_inner

            def __exit__(self_inner, exc_type, exc, tb):
                if fcntl is not None:
                    fcntl.flock(self_inner.handle.fileno(), fcntl.LOCK_UN)
                else:  # pragma: no cover
                    self_inner.handle.seek(0)
                    msvcrt.locking(self_inner.handle.fileno(), msvcrt.LK_UNLCK, 1)
                self_inner.handle.close()

        return _Ctx()

    _SENSITIVE_KEYS = {
        "source", "content", "content_b64", "code", "token", "key", "key_b64", "password",
        "dh_private", "instance_token", "deployment_token", "output", "data", "result",
        "args", "stdout", "stderr", "suggestion",
    }

    def _protect_value(self, value, key: str = ""):
        if isinstance(value, dict) and set(value.keys()) == {"__encrypted__"}:
            return value
        if key.lower() in self._SENSITIVE_KEYS and value is not None:
            return {"__encrypted__": self._at_rest_fernet.encrypt(json.dumps(value, ensure_ascii=False).encode("utf-8")).decode("ascii")}
        if isinstance(value, dict):
            return {str(k): self._protect_value(v, str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [self._protect_value(item, "") for item in value]
        return value

    def _unprotect_value(self, value):
        if isinstance(value, dict):
            if set(value.keys()) == {"__encrypted__"}:
                try:
                    return json.loads(self._at_rest_fernet.decrypt(str(value["__encrypted__"]).encode("ascii")).decode("utf-8"))
                except Exception:
                    return None
            return {str(k): self._unprotect_value(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._unprotect_value(item) for item in value]
        return value

    def write_json(self, rel: str | Path, value: dict, *, lock: bool = True) -> Path:
        target = self.path(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            context = self.locked(target) if lock else _null_context()
            with context:
                tmp = target.with_name(target.name + f".tmp-{os.getpid()}-{threading.get_ident()}")
                tmp.write_text(json.dumps(self._protect_value(value), ensure_ascii=False, indent=2), encoding="utf-8")
                try:
                    tmp.chmod(0o600)
                except OSError:
                    pass
                with open(tmp, "rb") as fh:
                    os.fsync(fh.fileno())
                os.replace(tmp, target)
                self._fsync_dir(target.parent)
        return target

    def read_json(self, rel: str | Path, default: Any = None) -> Any:
        target = self.path(rel)
        if not target.exists():
            return default
        with self._lock:
            try:
                return self._unprotect_value(json.loads(target.read_text(encoding="utf-8")))
            except Exception:
                return default

    def update_json(self, rel: str | Path, mutator, default: dict | None = None) -> dict:
        target = self.path(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            with self.locked(target):
                value = self.read_json(rel, default or {})
                value = mutator(value)
                tmp = target.with_name(target.name + f".tmp-{os.getpid()}-{threading.get_ident()}")
                tmp.write_text(json.dumps(self._protect_value(value), ensure_ascii=False, indent=2), encoding="utf-8")
                try:
                    tmp.chmod(0o600)
                except OSError:
                    pass
                os.replace(tmp, target)
                self._fsync_dir(target.parent)
                return value

    def write_bytes(self, rel: str | Path, data: bytes) -> Path:
        target = self.path(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            with self.locked(target):
                tmp = target.with_name(target.name + f".tmp-{os.getpid()}-{threading.get_ident()}")
                tmp.write_bytes(data)
                try:
                    tmp.chmod(0o600)
                except OSError:
                    pass
                with open(tmp, "rb") as fh:
                    os.fsync(fh.fileno())
                os.replace(tmp, target)
                self._fsync_dir(target.parent)
        return target

    def read_bytes(self, rel: str | Path) -> bytes:
        return self.path(rel).read_bytes()

    def append_jsonl(self, rel: str | Path, value: dict) -> Path:
        target = self.path(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(value, ensure_ascii=False) + "\n"
        with self._lock:
            with self.locked(target):
                with open(target, "a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
                try:
                    target.chmod(0o600)
                except OSError:
                    pass
        return target

    def iter_jsonl(self, rel: str | Path) -> Iterable[dict]:
        target = self.path(rel)
        if not target.exists():
            return []
        out = []
        with target.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return out

    def list_dirs(self, rel: str | Path) -> list[Path]:
        target = self.path(rel)
        if not target.exists():
            return []
        return sorted([p for p in target.iterdir() if p.is_dir()], key=lambda p: p.name)

    def list_files(self, rel: str | Path, pattern: str = "*.json") -> list[Path]:
        target = self.path(rel)
        if not target.exists():
            return []
        return sorted(target.glob(pattern), key=lambda p: p.name)

    def delete(self, rel: str | Path) -> None:
        target = self.path(rel)
        if target.is_dir():
            import shutil

            shutil.rmtree(target, ignore_errors=True)
        elif target.exists():
            target.unlink(missing_ok=True)

    def _fsync_dir(self, path: Path) -> None:
        try:
            fd = os.open(path, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError:
            pass

    @classmethod
    def _redact_event_value(cls, key: str, value):
        sensitive = {"source", "content", "content_b64", "data", "password", "token", "key", "key_b64", "text", "code", "url", "download_url", "note"}
        if key.lower() in sensitive:
            raw = value if isinstance(value, (bytes, str)) else json.dumps(value, ensure_ascii=False, default=str)
            if isinstance(raw, str):
                raw = raw.encode("utf-8", "replace")
            return {"redacted": True, "sha256": hashlib.sha256(raw).hexdigest()}
        if isinstance(value, dict):
            return {str(k): cls._redact_event_value(str(k), v) for k, v in value.items()}
        if isinstance(value, list):
            return [cls._redact_event_value("", item) for item in value]
        return value

    def event(self, kind: str, payload: dict, actor: str = "system") -> dict:
        safe_payload = self._redact_event_value("", payload)
        event = {
            "id": new_id("evt_"),
            "kind": kind,
            "actor": actor,
            "ts": now_iso(),
            "payload": safe_payload,
        }
        day = time.strftime("%Y-%m-%d")
        self.append_jsonl(f"events/{day}.jsonl", event)
        return event

    def recent_events(self, limit: int = 200) -> list[dict]:
        files = sorted(self.path("events").glob("*.jsonl"), reverse=True)
        events: list[dict] = []
        for path in files:
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except OSError:
                continue
            for line in reversed(lines):
                if not line.strip():
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
                if len(events) >= limit:
                    return list(reversed(events))
        return list(reversed(events))


class _null_context:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False
