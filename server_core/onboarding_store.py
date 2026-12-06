from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Callable

from cryptography.fernet import Fernet


class OnboardingStore:
    """Small encrypted JSON store for deployments, registrations and rules."""

    def __init__(self, data_dir: Path):
        self.directory = Path(data_dir) / "onboarding"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.key_path = self.directory / "store.key"
        self.path = self.directory / "store.enc"
        self._lock = threading.RLock()
        if not self.key_path.exists():
            key = Fernet.generate_key()
            self.key_path.write_bytes(key)
            try:
                self.key_path.chmod(0o600)
            except OSError:
                pass
        try:
            self.key_path.chmod(0o600)
        except OSError:
            pass
        self._fernet = Fernet(self.key_path.read_bytes().strip())

    def _empty(self) -> dict:
        return {"deployments": {}, "one_time": {}, "pending": {}, "registrations": {}, "rules": []}

    def load(self) -> dict:
        with self._lock:
            if not self.path.exists():
                return self._empty()
            try:
                raw = self._fernet.decrypt(self.path.read_bytes())
                data = json.loads(raw.decode("utf-8"))
            except Exception:
                return self._empty()
            base = self._empty()
            if isinstance(data, dict):
                base.update(data)
            return base

    def save(self, data: dict) -> None:
        with self._lock:
            payload = json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8")
            encrypted = self._fernet.encrypt(payload)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_bytes(encrypted)
            try:
                tmp.chmod(0o600)
            except OSError:
                pass
            tmp.replace(self.path)

    def update(self, mutator: Callable[[dict], Any]) -> Any:
        with self._lock:
            data = self.load()
            result = mutator(data)
            self.save(data)
            return result
