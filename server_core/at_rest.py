from __future__ import annotations

import json
import os
import secrets
import threading
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

_LOCK = threading.RLock()
_FERNET_CACHE: dict[str, Fernet] = {}
_FORMAT = "fernet-v1"


def key_path(data_dir: Path | str) -> Path:
    return Path(data_dir) / ".at_rest.key"


def _get_fernet(data_dir: Path | str, create: bool = False) -> Fernet | None:
    path = key_path(data_dir)
    with _LOCK:
        cached = _FERNET_CACHE.get(str(path.resolve()))
        if cached is not None:
            return cached
        if not path.exists():
            if not create:
                return None
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(Fernet.generate_key())
            try:
                path.chmod(0o600)
            except OSError:
                pass
        try:
            path.chmod(0o600)
        except OSError:
            pass
        fernet = Fernet(path.read_bytes().strip())
        _FERNET_CACHE[str(path.resolve())] = fernet
        return fernet


def write_encrypted_json(path: Path | str, data_dir: Path | str | None, value: dict) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fernet = _get_fernet(data_dir, create=True) if data_dir is not None else None
    raw = json.dumps(value, ensure_ascii=False).encode("utf-8")
    if fernet is not None:
        serialized = {"format": _FORMAT, "data": fernet.encrypt(raw).decode("ascii")}
    else:
        serialized = value
    tmp = target.with_name(target.name + f".tmp-{os.getpid()}-{secrets.token_hex(4)}")
    tmp.write_text(json.dumps(serialized, ensure_ascii=False), encoding="utf-8")
    try:
        tmp.chmod(0o600)
    except OSError:
        pass
    tmp.replace(target)
    try:
        target.chmod(0o600)
    except OSError:
        pass


def read_encrypted_json(path: Path | str, data_dir: Path | str | None) -> dict | None:
    target = Path(path)
    try:
        value = json.loads(target.read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(value, dict):
        return None
    if value.get("format") == _FORMAT and "data" in value:
        if data_dir is None:
            return None
        fernet = _get_fernet(data_dir, create=False)
        if fernet is None:
            return None
        try:
            return json.loads(fernet.decrypt(str(value["data"]).encode("ascii")).decode("utf-8"))
        except (InvalidToken, ValueError, json.JSONDecodeError):
            return None
    return value
