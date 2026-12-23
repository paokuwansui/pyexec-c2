"""Editable payload generation templates and Python compatibility profiles.

Three built-in presets are always available:

* ``modern_py3`` - current Python 3 source
* ``legacy_py3`` - Python 3.4 compatible source (no f-strings + shims)
* ``python2`` - Python 2.7 targeted source (transpiled + shims)

Every generated payload and Beacon is bound to one template id/profile.  The
task delivery layer uses the same binding to adapt plugin/script source before
it is sent to the Beacon, so changing the bootstrap style does not leave
modern f-string source flowing to an old interpreter.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Any

from .config_runtime import RUNTIME_CONFIG_SOURCE
from .file_store import now_iso
from .implant_transports import get_transport_source
from .onboarding_bootstrap import BOOTSTRAP_SOURCE
from .onboarding_transports import get_onboarding_transport_source
from .onetime_bootstrap import ONETIME_BOOTSTRAP_SOURCE
from .py2_crypto_source import PY2_CRYPTO_SOURCE
from .python_compat import PROFILES, compat_prelude, transform_source

TEMPLATE_SOURCE_FIELDS = (
    "runtime_template",
    "bootstrap_template",
    "onetime_template",
    "task_prelude",
)

BUILTIN_TEMPLATES: tuple[dict[str, Any], ...] = (
    {
        "id": "modern_py3",
        "name": "最新 Python 3 模板",
        "profile": "py3_modern",
        "description": "当前默认模板，支持 f-string 和完整 Python 3 运行时。",
    },
    {
        "id": "legacy_py3",
        "name": "Python 3.4 兼容模板",
        "profile": "py3_legacy",
        "description": "适用于缺少 f-string 的 Python 3.4：自动改写 f-string 并注入 secrets 等兼容层。",
    },
    {
        "id": "python2",
        "name": "Python 2.7 兼容模板",
        "profile": "py2",
        "description": "面向 Python 2.7：改写 f-string/Python 3 语法并注入 urllib、secrets、exec 等兼容层。",
    },
)
BUILTIN_IDS = tuple(item["id"] for item in BUILTIN_TEMPLATES)


class PayloadTemplateError(ValueError):
    pass


def _server_root() -> Path:
    return Path(__file__).resolve().parent


def _raw_sources() -> dict[str, str]:
    root = _server_root()
    return {
        "runtime": (root / "implant_runtime.py").read_text(encoding="utf-8"),
        "bootstrap": BOOTSTRAP_SOURCE,
        "onetime": ONETIME_BOOTSTRAP_SOURCE,
        "config_runtime": RUNTIME_CONFIG_SOURCE,
    }


def _profile_defaults(profile: str) -> dict[str, str]:
    raw = _raw_sources()
    return {
        "runtime_template": transform_source(raw["runtime"], profile, include_prelude=False),
        "bootstrap_template": transform_source(raw["bootstrap"], profile, include_prelude=False),
        "onetime_template": transform_source(raw["onetime"], profile, include_prelude=False),
        "task_prelude": compat_prelude(profile),
    }


class PayloadTemplateManager:
    def __init__(self, runtime):
        self.runtime = runtime
        self._lock = threading.RLock()
        runtime_dir = getattr(getattr(runtime, "settings", None), "runtime_dir", None)
        self.path = Path(runtime_dir) / "payload_templates.json" if runtime_dir else None
        self._state: dict[str, Any] | None = None

    # ---------------- persistence ----------------
    def _empty_state(self) -> dict[str, Any]:
        return {"overrides": {}, "custom": {}}

    def _load_state(self) -> dict[str, Any]:
        if self._state is not None:
            return self._state
        state = self._empty_state()
        if self.path and self.path.exists():
            try:
                parsed = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(parsed, dict):
                    overrides = parsed.get("overrides")
                    custom = parsed.get("custom")
                    if isinstance(overrides, dict):
                        state["overrides"] = {str(k): v for k, v in overrides.items() if isinstance(v, dict)}
                    if isinstance(custom, dict):
                        state["custom"] = {str(k): v for k, v in custom.items() if isinstance(v, dict)}
            except Exception:
                # Keep defaults usable if the editable template cache is damaged.
                state = self._empty_state()
        self._state = state
        return state

    def _save_state(self) -> None:
        if not self.path:
            return
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            payload = json.dumps(self._load_state(), ensure_ascii=False, indent=2, sort_keys=True)
            with tmp.open("w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            tmp.replace(self.path)

    # ---------------- metadata / defaults ----------------
    @staticmethod
    def _builtin_meta(template_id: str) -> dict[str, Any]:
        for item in BUILTIN_TEMPLATES:
            if item["id"] == template_id:
                return dict(item)
        raise PayloadTemplateError("unknown built-in template: " + str(template_id))

    @staticmethod
    def _public_meta(record: dict[str, Any]) -> dict[str, Any]:
        profile = str(record.get("profile") or "py3_modern")
        info = PROFILES.get(profile) or PROFILES["py3_modern"]
        return {
            "id": str(record.get("id") or ""),
            "name": str(record.get("name") or record.get("id") or ""),
            "profile": profile,
            "profile_label": info.get("label", profile),
            "min_version": info.get("min_version", ""),
            "description": str(record.get("description") or info.get("description") or ""),
            "builtin": bool(record.get("builtin")),
            "customized": bool(record.get("customized")),
            "base_id": str(record.get("base_id") or ""),
            "updated_at": str(record.get("updated_at") or ""),
        }

    def _default_record(self, template_id: str) -> dict[str, Any]:
        meta = self._builtin_meta(template_id)
        profile = meta["profile"]
        record = {
            "id": meta["id"],
            "name": meta["name"],
            "profile": profile,
            "description": meta["description"],
            "builtin": True,
            "customized": False,
            "base_id": "",
            "created_at": "",
            "updated_at": "",
        }
        record.update(_profile_defaults(profile))
        return record

    def _merged_record(self, template_id: str) -> dict[str, Any]:
        state = self._load_state()
        if template_id in BUILTIN_IDS:
            record = self._default_record(template_id)
            override = state["overrides"].get(template_id)
            if isinstance(override, dict):
                for key in TEMPLATE_SOURCE_FIELDS:
                    if isinstance(override.get(key), str):
                        record[key] = override[key]
                if isinstance(override.get("name"), str) and override["name"].strip():
                    record["name"] = override["name"].strip()
                if isinstance(override.get("description"), str):
                    record["description"] = override["description"]
                record["customized"] = True
                record["updated_at"] = str(override.get("updated_at") or "")
            return record
        custom = state["custom"].get(template_id)
        if not isinstance(custom, dict):
            raise PayloadTemplateError("payload template not found: " + str(template_id))
        profile = str(custom.get("profile") or "py3_modern")
        if profile not in PROFILES:
            profile = "py3_modern"
        base = _profile_defaults(profile)
        record = {
            "id": template_id,
            "name": str(custom.get("name") or "自定义模板"),
            "profile": profile,
            "description": str(custom.get("description") or ""),
            "builtin": False,
            "customized": True,
            "base_id": str(custom.get("base_id") or ""),
            "created_at": str(custom.get("created_at") or ""),
            "updated_at": str(custom.get("updated_at") or ""),
        }
        for key in TEMPLATE_SOURCE_FIELDS:
            value = custom.get(key)
            record[key] = value if isinstance(value, str) else base[key]
        return record

    # ---------------- public API ----------------
    def default_id(self) -> str:
        return BUILTIN_IDS[0]

    def list(self) -> list[dict[str, Any]]:
        with self._lock:
            state = self._load_state()
            records = []
            for template_id in BUILTIN_IDS:
                records.append(self._public_meta(self._merged_record(template_id)))
            for template_id in sorted(state["custom"].keys()):
                try:
                    records.append(self._public_meta(self._merged_record(template_id)))
                except PayloadTemplateError:
                    continue
            return records

    def get(self, template_id: str | None = None) -> dict[str, Any]:
        with self._lock:
            tid = str(template_id or self.default_id())
            record = self._merged_record(tid)
            result = self._public_meta(record)
            for key in TEMPLATE_SOURCE_FIELDS:
                result[key] = str(record.get(key) or "")
            return result

    def resolve(self, template_id: str | None = None) -> dict[str, Any]:
        try:
            return self.get(template_id)
        except PayloadTemplateError:
            if template_id:
                raise
            return self.get(self.default_id())

    def save(self, template_id: str, patch: dict[str, Any]) -> dict[str, Any]:
        tid = str(template_id or "").strip()
        if not tid:
            raise PayloadTemplateError("template_id is required")
        with self._lock:
            state = self._load_state()
            current = self._merged_record(tid)
            fields: dict[str, Any] = {}
            if "name" in patch:
                name = str(patch.get("name") or "").strip()
                if not name or len(name) > 120:
                    raise PayloadTemplateError("template name must be 1..120 characters")
                fields["name"] = name
            if "description" in patch:
                fields["description"] = str(patch.get("description") or "")[:500]
            for key in TEMPLATE_SOURCE_FIELDS:
                if key not in patch:
                    continue
                value = patch.get(key)
                if not isinstance(value, str):
                    raise PayloadTemplateError(f"{key} must be text")
                if len(value) > 2_000_000:
                    raise PayloadTemplateError(f"{key} is too large")
                fields[key] = value
            if tid in BUILTIN_IDS:
                # Editing a preset creates a reversible server-side override.
                stored = {
                    key: fields.get(key, current.get(key, ""))
                    for key in TEMPLATE_SOURCE_FIELDS
                }
                if "name" in fields:
                    stored["name"] = fields["name"]
                if "description" in fields:
                    stored["description"] = fields["description"]
                stored["updated_at"] = now_iso()
                state["overrides"][tid] = stored
            else:
                if tid not in state["custom"]:
                    raise PayloadTemplateError("payload template not found: " + tid)
                item = state["custom"][tid]
                for key in TEMPLATE_SOURCE_FIELDS:
                    if key in fields:
                        item[key] = fields[key]
                if "name" in fields:
                    item["name"] = fields["name"]
                if "description" in fields:
                    item["description"] = fields["description"]
                item["updated_at"] = now_iso()
            self._save_state()
            return self.get(tid)

    def reset(self, template_id: str) -> dict[str, Any]:
        tid = str(template_id or "").strip()
        if not tid:
            raise PayloadTemplateError("template_id is required")
        with self._lock:
            state = self._load_state()
            if tid in BUILTIN_IDS:
                state["overrides"].pop(tid, None)
                self._save_state()
                return self.get(tid)
            if tid in state["custom"]:
                item = state["custom"][tid]
                base_id = str(item.get("base_id") or "")
                profile = str(item.get("profile") or "py3_modern")
                if profile not in PROFILES:
                    profile = "py3_modern"
                defaults = _profile_defaults(profile)
                for key in TEMPLATE_SOURCE_FIELDS:
                    item[key] = defaults[key]
                item["updated_at"] = now_iso()
                item["reset_from"] = base_id
                self._save_state()
                return self.get(tid)
            raise PayloadTemplateError("payload template not found: " + tid)

    def create(self, name: str, base_id: str | None = None, profile: str | None = None) -> dict[str, Any]:
        clean_name = str(name or "").strip()
        if not clean_name or len(clean_name) > 120:
            raise PayloadTemplateError("template name must be 1..120 characters")
        base = self.resolve(base_id or self.default_id())
        target_profile = str(profile or base.get("profile") or "py3_modern")
        if target_profile not in PROFILES:
            raise PayloadTemplateError("unknown Python profile: " + target_profile)
        with self._lock:
            state = self._load_state()
            tid = "tpl_" + secrets.token_hex(6)
            fields = _profile_defaults(target_profile)
            custom = {
                "id": tid,
                "name": clean_name,
                "profile": target_profile,
                "description": str(base.get("description") or ""),
                "base_id": str(base.get("id") or ""),
                "created_at": now_iso(),
                "updated_at": now_iso(),
            }
            custom.update(fields)
            state["custom"][tid] = custom
            self._save_state()
            return self.get(tid)

    def delete(self, template_id: str) -> dict[str, Any]:
        tid = str(template_id or "").strip()
        with self._lock:
            state = self._load_state()
            if tid in BUILTIN_IDS:
                raise PayloadTemplateError("built-in templates cannot be deleted; use reset instead")
            if tid not in state["custom"]:
                raise PayloadTemplateError("payload template not found: " + tid)
            state["custom"].pop(tid, None)
            self._save_state()
            return {"deleted": True, "template_id": tid}

    # ---------------- source composition ----------------
    @staticmethod
    def _prefixed(profile: str, *parts: str) -> str:
        prelude = compat_prelude(profile)
        body = "\n\n".join(part for part in parts if part is not None)
        return (prelude + "\n" + body) if prelude else body

    @staticmethod
    def _crypto_source(profile: str) -> str:
        if profile == "py2":
            return PY2_CRYPTO_SOURCE
        raw = (_server_root() / "crypto.py").read_text(encoding="utf-8")
        return transform_source(raw, profile, include_prelude=False)

    def compose_stage2(self, template: dict[str, Any], protocol: str, config_init: str) -> str:
        profile = str(template.get("profile") or "py3_modern")
        raw = _raw_sources()
        crypto_source = self._crypto_source(profile)
        config_runtime = transform_source(raw["config_runtime"], profile, include_prelude=False)
        transport_source = transform_source(get_transport_source(str(protocol or "tcp")), profile, include_prelude=False)
        body = str(template.get("runtime_template") or "")
        if "CONFIG = __CONFIG_JSON__" not in body:
            raise PayloadTemplateError("runtime_template must contain CONFIG = __CONFIG_JSON__")
        body = body.replace("CONFIG = __CONFIG_JSON__", config_init)
        if "# __TRANSPORT_CODE__" in body:
            body = body.replace("# __TRANSPORT_CODE__", transport_source)
        else:
            body = body + "\n\n" + transport_source
        body = transform_source(body, profile, include_prelude=False)
        return self._prefixed(profile, crypto_source, config_runtime, body)

    def compose_registration(self, template: dict[str, Any], protocol: str, config_init: str) -> str:
        profile = str(template.get("profile") or "py3_modern")
        raw = _raw_sources()
        crypto_source = self._crypto_source(profile)
        config_runtime = transform_source(raw["config_runtime"], profile, include_prelude=False)
        transport_source = transform_source(get_onboarding_transport_source(str(protocol or "tcp")), profile, include_prelude=False)
        body = str(template.get("bootstrap_template") or "")
        if "CONFIG = __ONBOARD_CONFIG__" not in body:
            raise PayloadTemplateError("bootstrap_template must contain CONFIG = __ONBOARD_CONFIG__")
        body = body.replace("CONFIG = __ONBOARD_CONFIG__", config_init)
        if "# __ONBOARD_TRANSPORT_CODE__" in body:
            body = body.replace("# __ONBOARD_TRANSPORT_CODE__", transport_source)
        else:
            body = body + "\n\n" + transport_source
        body = transform_source(body, profile, include_prelude=False)
        return self._prefixed(profile, crypto_source, config_runtime, body)

    def compose_onetime(self, template: dict[str, Any], protocol: str, config_init: str) -> str:
        profile = str(template.get("profile") or "py3_modern")
        raw = _raw_sources()
        crypto_source = self._crypto_source(profile)
        config_runtime = transform_source(raw["config_runtime"], profile, include_prelude=False)
        transport_source = transform_source(get_onboarding_transport_source(str(protocol or "tcp")), profile, include_prelude=False)
        body = str(template.get("onetime_template") or "")
        if "CONFIG = __ONETIME_CONFIG__" not in body:
            raise PayloadTemplateError("onetime_template must contain CONFIG = __ONETIME_CONFIG__")
        body = body.replace("CONFIG = __ONETIME_CONFIG__", config_init)
        if "# __ONBOARD_TRANSPORT_CODE__" in body:
            body = body.replace("# __ONBOARD_TRANSPORT_CODE__", transport_source)
        else:
            body = body + "\n\n" + transport_source
        body = transform_source(body, profile, include_prelude=False)
        return self._prefixed(profile, crypto_source, config_runtime, body)

    def adapt_task_source(self, source: str, template: dict[str, Any]) -> str:
        profile = str(template.get("profile") or "py3_modern")
        transformed = transform_source(source, profile, include_prelude=False)
        if profile == "py3_modern":
            custom_prelude = str(template.get("task_prelude") or "")
            return (custom_prelude + "\n" + transformed) if custom_prelude else transformed
        prelude = str(template.get("task_prelude") or compat_prelude(profile))
        return (prelude + "\n" + transformed) if prelude else transformed
