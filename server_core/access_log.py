from __future__ import annotations

import base64
import json
import os
import re
import secrets
import threading
from datetime import datetime
from pathlib import Path

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None

MAX_BODY_CAPTURE = 4096
MAX_BODY_PREVIEW = 2048
DEFAULT_MAX_BYTES = 4 * 1024 * 1024
DEFAULT_KEEP_ENTRIES = 3000

_PATH_LOCKS: dict[str, threading.RLock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def _path_lock(path: Path) -> threading.RLock:
    key = str(path.resolve())
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.RLock()
            _PATH_LOCKS[key] = lock
        return lock


def _encode_body_preview(raw: bytes, truncated: bool) -> tuple[str, str, bool]:
    if not raw:
        return "", "empty", bool(truncated)
    try:
        text = raw.decode("utf-8")
        printable = all(ch in "\r\n\t" or ord(ch) >= 32 for ch in text)
    except UnicodeDecodeError:
        text = ""
        printable = False
    if printable:
        preview = text[:MAX_BODY_PREVIEW]
        return preview, "utf-8", bool(truncated or len(text) > MAX_BODY_PREVIEW)
    preview = base64.b64encode(raw[:MAX_BODY_PREVIEW]).decode("ascii")
    return preview, "base64", bool(truncated or len(raw) > MAX_BODY_PREVIEW)


def build_access_entry(
    *,
    method: str,
    scheme: str,
    host: str,
    path: str,
    query: str,
    client_ip: str,
    status: int,
    response_bytes: int,
    duration_ms: float,
    meta: dict | None,
    user_agent: str = "",
    referer: str = "",
    content_type: str = "",
    content_length: int | None = None,
    body_raw: bytes = b"",
    body_truncated: bool = False,
) -> dict:
    meta = dict(meta or {})
    url = f"{scheme}://{host}{path}" if host else path
    if query:
        url = f"{url}?{query}"
    body_preview, body_encoding, preview_truncated = _encode_body_preview(bytes(body_raw), body_truncated)
    entry = {
        "id": secrets.token_hex(8),
        "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
        "method": method,
        "scheme": scheme,
        "host": host,
        "path": path,
        "query": query,
        "url": url,
        "client_ip": client_ip,
        "status": int(status),
        "response_bytes": int(response_bytes),
        "duration_ms": round(float(duration_ms), 2),
        "kind": str(meta.pop("kind", "") or "request"),
        "reason": str(meta.pop("reason", "") or ""),
        "user_agent": user_agent[:512],
        "referer": referer[:512],
        "content_type": content_type[:128],
        "content_length": content_length,
        "body_preview": body_preview,
        "body_encoding": body_encoding,
        "body_truncated": preview_truncated,
    }
    for key, value in meta.items():
        if value is not None and value != "":
            entry[key] = value
    return entry


def _redact_locator(value: str) -> str:
    out = str(value or "")
    for prefix in ("/p/", "/u/", "/d/"):
        out = re.sub(
            rf"({re.escape(prefix)})[A-Za-z0-9_-]{{8,256}}",
            r"\1<redacted>",
            out,
        )
    return out


def redact_access_log_entry(entry: dict) -> dict:
    row = dict(entry)
    for key in ("url", "path"):
        if key in row:
            row[key] = _redact_locator(str(row[key]))
    if row.get("query"):
        row["query"] = "<redacted>"
    if row.get("body_preview"):
        row["body_preview"] = "<redacted>"
    row["redacted"] = True
    return row


class AccessLog:
    def __init__(
        self,
        path: Path | str,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        keep_entries: int = DEFAULT_KEEP_ENTRIES,
    ) -> None:
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.max_bytes = max(64 * 1024, int(max_bytes))
        self.keep_entries = max(50, int(keep_entries))

    def _prepare(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self.path.parent.chmod(0o700)
        except OSError:
            pass

    def append(self, entry: dict) -> None:
        self._prepare()
        line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
        thread_lock = _path_lock(self.path)
        with thread_lock:
            with self.lock_path.open("a+b") as lock_handle:
                try:
                    self.lock_path.chmod(0o600)
                except OSError:
                    pass
                if fcntl is not None:
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
                try:
                    with self.path.open("a", encoding="utf-8") as handle:
                        handle.write(line)
                        handle.flush()
                    try:
                        self.path.chmod(0o600)
                    except OSError:
                        pass
                    if self.path.stat().st_size > self.max_bytes:
                        lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
                        kept = lines[-self.keep_entries:]
                        tmp = self.path.with_name(self.path.name + f".tmp-{os.getpid()}-{secrets.token_hex(4)}")
                        tmp.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
                        try:
                            tmp.chmod(0o600)
                        except OSError:
                            pass
                        tmp.replace(self.path)
                finally:
                    if fcntl is not None:
                        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)

    def clear(self) -> int:
        self._prepare()
        thread_lock = _path_lock(self.path)
        with thread_lock:
            with self.lock_path.open("a+b") as lock_handle:
                try:
                    self.lock_path.chmod(0o600)
                except OSError:
                    pass
                if fcntl is not None:
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
                try:
                    count = 0
                    if self.path.exists():
                        count = sum(1 for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip())
                        self.path.write_text("", encoding="utf-8")
                    else:
                        self.path.touch()
                    try:
                        self.path.chmod(0o600)
                    except OSError:
                        pass
                    return count
                finally:
                    if fcntl is not None:
                        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)

    def recent_transfers(self, limit: int = 20) -> list[dict]:
        limit = max(1, min(100, int(limit or 20)))
        if not self.path.exists():
            return []
        thread_lock = _path_lock(self.path)
        with thread_lock:
            if fcntl is not None and self.lock_path.exists():
                with self.lock_path.open("a+b") as lock_handle:
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_SH)
                    try:
                        lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
                    finally:
                        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
            else:
                lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
        out: list[dict] = []
        for line in reversed(lines):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(value, dict):
                continue
            kind = str(value.get("kind") or "")
            if int(value.get("status") or 0) != 200 or kind not in {"file_upload", "file_download"}:
                continue
            try:
                file_size = int(value.get("file_size") or value.get("response_bytes") or value.get("content_length") or 0)
            except (TypeError, ValueError):
                file_size = 0
            out.append({
                "id": value.get("id", ""),
                "timestamp": value.get("timestamp", ""),
                "kind": kind,
                "client_ip": value.get("client_ip", ""),
                "file_name": value.get("file_name") or value.get("filename") or "",
                "filename": value.get("filename", ""),
                "file_size": file_size,
                "response_bytes": int(value.get("response_bytes") or 0),
                "artifact_id": value.get("artifact_id", ""),
                "path": value.get("path", ""),
            })
            if len(out) >= limit:
                break
        return list(reversed(out))

    def read(self, limit: int = 200) -> list[dict]:
        limit = max(1, min(1000, int(limit or 200)))
        if not self.path.exists():
            return []
        thread_lock = _path_lock(self.path)
        with thread_lock:
            if fcntl is not None and self.lock_path.exists():
                with self.lock_path.open("a+b") as lock_handle:
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_SH)
                    try:
                        lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
                    finally:
                        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
            else:
                lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
        entries: list[dict] = []
        for line in reversed(lines):
            if not line.strip():
                continue
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                entries.append(value)
            if len(entries) >= limit:
                break
        return entries
