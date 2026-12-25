from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any
import ast

from .code_delivery import CodeDeliveryPipeline
from .file_store import FileStore, new_id, now_iso
from .code_sanitizer import strip_comments


class TaskError(Exception):
    pass


_PLUGIN_ALIASES = {
    "masquerade": "processhide",
    "lmasquerade": "lprocesshide",
    "wmasquerade": "wprocesshide",
    "nic": "netif",
    "ipconfig": "netif",
    "ifconfig": "netif",
}


class TaskEngine:
    TASK_LEASE_SECONDS = 8.0
    MAX_RESULT_CHUNKS = 8192
    MAX_RESULT_CHUNK_BYTES = 1024 * 1024
    MAX_RESULT_TOTAL_BYTES = 64 * 1024 * 1024
    # 0 disables the automatic post-ACK execution timeout. Long-running tasks
    # stay active until they return, are manually cancelled, or the server restarts.
    EXECUTION_TIMEOUT_SECONDS = 0.0

    def __init__(self, store: FileStore, pipeline: CodeDeliveryPipeline):
        self.store = store
        self.pipeline = pipeline
        self._lock = threading.RLock()
        self._leases: dict[str, dict] = {}
        self._execution_deadlines: dict[str, tuple[str, float]] = {}
        self._last_cancel_scan = 0.0
        self.source_adapter = None
        self._recover_interrupted_tasks()

    def _adapt_source(self, beacon_id: str, source: str) -> str:
        adapter = getattr(self, "source_adapter", None)
        if not source or not callable(adapter):
            return source
        return adapter(str(beacon_id or ""), source)

    def _recover_interrupted_tasks(self) -> None:
        for directory in self.store.list_dirs("tasks"):
            path = self.store.path(f"tasks/{directory.name}/task.json")
            record = self.store.read_json(f"tasks/{directory.name}/task.json", default={})
            if not record or record.get("status") not in {"dispatched", "starting", "running", "cancel_requested"}:
                continue
            result = self.store.read_json(f"results/{directory.name}/result.json", default={}) or {}
            if result.get("status") in {"succeeded", "failed", "cancelled"}:
                record["status"] = result["status"]
                record["output"] = result.get("output", "")
                record["error"] = result.get("error", "")
                record["finished_at"] = result.get("received_at") or record.get("finished_at") or now_iso()
                record["lease_until"] = None
                self.store.write_json(f"tasks/{directory.name}/task.json", record)
                continue
            record["status"] = "failed"
            record["error"] = "server restarted while task was in flight; retry manually"
            record["finished_at"] = now_iso()
            record["lease_until"] = None
            record["interrupted_at"] = now_iso()
            self.store.write_json(f"tasks/{directory.name}/task.json", record)
            self.store.event(
                "task.interrupted_on_restart",
                {"task_id": directory.name, "beacon_id": record.get("beacon_id")},
            )

    def create_task(
        self,
        beacon_id: str,
        *,
        plugin: str,
        mode: str = "plugin",
        source: str | None = None,
        args: dict | None = None,
        source_type: str = "plugin",
        risk: str = "R1",
        display: str = "",
        enqueue: bool = True,
    ) -> dict:
        task_id = new_id("task_")
        original_plugin = plugin
        if source is None:
            plugin = self.resolve_plugin(beacon_id, plugin)
            source = self.pipeline_source_for_plugin(plugin, self._beacon_platform(beacon_id))
            self._validate_plugin_platform(beacon_id, plugin, source)
            source_type = "plugin"
        inline_removed = 0
        if plugin in {"lpython", "wpython"} and isinstance(args, dict) and args.get("code"):
            inline = strip_comments(str(args["code"]), filename="<inline-python>")
            args = dict(args)
            args["code"] = inline.source
            inline_removed = inline.removed_tokens
        prepared = self.pipeline.prepare(source, source_type, ref=task_id, filename=f"<{plugin or mode}>")
        wire_size = len(json.dumps({"source": prepared.source, "args": args or {}}, ensure_ascii=False).encode("utf-8"))
        if wire_size > 20 * 1024:
            raise TaskError(f"task payload exceeds 20KB transport limit ({wire_size} bytes); use chunked file upload or a smaller script")
        record = {
            "id": task_id,
            "beacon_id": beacon_id,
            "plugin": plugin,
            "mode": mode,
            "args": args or {},
            "risk": risk,
            "display": display or original_plugin,
            "status": "queued",
            "created_at": now_iso(),
            "dispatched_at": None,
            "started_at": None,
            "finished_at": None,
            "source_type": source_type,
            "original_hash": prepared.original_hash,
            "stripped_hash": prepared.stripped_hash,
            "removed_comment_tokens": prepared.removed_tokens + inline_removed,
            "inline_removed_comment_tokens": inline_removed,
            "source": prepared.source,
            "output": "",
            "error": "",
            "result": None,
        }
        self.store.write_json(f"tasks/{task_id}/task.json", record)
        if enqueue:
            with self._lock:
                queue_path = self.store.path(f"queues/{beacon_id}/pending.jsonl")
                queue_path.parent.mkdir(parents=True, exist_ok=True)
                self.store.append_jsonl(
                    f"queues/{beacon_id}/pending.jsonl",
                    {"task_id": task_id, "created_at": record["created_at"]},
                )
        self.store.event("task.created", {"task_id": task_id, "beacon_id": beacon_id, "plugin": plugin, "mode": mode})
        return self._public(record)

    @staticmethod
    def _manifest_platform(source: str) -> str:
        try:
            tree = ast.parse(source)
            for node in tree.body:
                if isinstance(node, ast.Assign) and len(node.targets) == 1:
                    target = node.targets[0]
                    if isinstance(target, ast.Name) and target.id == "PLUGIN":
                        value = ast.literal_eval(node.value)
                        if isinstance(value, dict):
                            return str(value.get("platform", "") or "").lower()
        except Exception:
            pass
        return ""

    def _validate_plugin_platform(self, beacon_id: str, plugin: str, source: str) -> None:
        if not plugin or plugin.startswith("control."):
            return
        beacon = self.store.read_json(f"beacons/{beacon_id}/beacon.json", default={}) or {}
        beacon_platform = str(beacon.get("platform", "") or "").lower()
        if beacon_platform not in {"linux", "windows"}:
            return
        plugin_platform = self._manifest_platform(source)
        if plugin_platform and plugin_platform not in {"all", beacon_platform}:
            raise TaskError(f"plugin {plugin} platform {plugin_platform} does not match beacon platform {beacon_platform}")

    def _plugin_exists(self, name: str, platform_dir: str = "") -> bool:
        plugins_root = self.store.root.parent / "implant_plugins"
        for path in plugins_root.rglob("*.py"):
            rel = path.relative_to(plugins_root).as_posix()
            if platform_dir and not (rel.startswith(platform_dir + "/") or rel.startswith("common/") or "/" not in rel):
                continue
            if path.stem == name or rel[:-3] == name:
                return True
        return False

    def _beacon_platform(self, beacon_id: str) -> str:
        record = self.store.read_json(f"beacons/{beacon_id}/beacon.json", default={}) or {}
        platform = str((record or {}).get("platform") or "").strip().lower()
        return platform if platform in {"linux", "windows"} else ""

    def resolve_plugin(self, beacon_id: str, plugin: str) -> str:
        if not plugin or plugin.startswith("control."):
            return plugin
        record = self.store.read_json(f"beacons/{beacon_id}/beacon.json", default={})
        platform = str(record.get("platform", "")).lower()
        platform_dir = platform if platform in {"linux", "windows"} else ""
        prefix = "l" if platform == "linux" else "w" if platform == "windows" else ""
        requested = _PLUGIN_ALIASES.get(plugin, plugin)
        # Prefer plugins in the beacon platform's own directory so Windows can
        # expose native names such as exec/powershell without colliding with
        # Linux plugins.
        if platform_dir and self._plugin_exists(requested, platform_dir):
            return requested
        if prefix:
            prefixed = prefix + requested
            if self._plugin_exists(prefixed, platform_dir):
                return prefixed
        if not platform_dir and self._plugin_exists(requested):
            return requested
        return plugin

    @staticmethod
    def _ascii_plugin_delivery_source(source: str, fallback: str) -> str:
        ascii_name = re.sub(r"[^A-Za-z0-9_.-]", "_", str(fallback or "plugin")) or "plugin"

        def replace_name(match: re.Match) -> str:
            value = match.group(2)
            if value.isascii():
                return match.group(0)
            return f'{match.group(1)}{ascii_name}{match.group(3)}'

        delivered = re.sub(r'("name"\s*:\s*")([^"\r\n]*)(")', replace_name, source)
        if not delivered.isascii():
            raise TaskError("plugin delivery source must be ASCII-only")
        return delivered

    def pipeline_source_for_plugin(self, plugin: str, platform: str = "") -> str:
        # Plugin names use command names; nested module paths such as
        # common/mkdir are also accepted.  When a platform is known, prefer
        # that platform's implementation so plugins that share the same
        # command name (for example Linux/Windows curl) resolve correctly.
        candidates = [plugin, plugin.replace(".", "/"), plugin.replace(".", "_")]
        roots = [self.store.root.parent / "implant_plugins"]
        platform = str(platform or "").strip().lower()

        def find(only_platform: bool):
            for candidate in candidates:
                for root in roots:
                    for path in sorted(root.rglob("*.py")):
                        rel = path.relative_to(root).as_posix()
                        if only_platform and platform and not (
                            rel.startswith(platform + "/") or rel.startswith("common/") or "/" not in rel
                        ):
                            continue
                        stem = rel[:-3]
                        if candidate in {stem, path.stem, path.name}:
                            return path
            return None

        path = find(True) if platform else None
        if path is None:
            path = find(False)
        if path is not None:
            source = path.read_text(encoding="utf-8")
            return self._ascii_plugin_delivery_source(source, path.stem)
        raise TaskError(f"implant plugin not found: {plugin}")

    def create_script_task(self, beacon_id: str, source: str, args: dict | None = None) -> dict:
        return self.create_task(
            beacon_id,
            plugin="python",
            mode="script",
            source=source,
            args=args or {},
            source_type="script",
            risk="R3",
            display="Python 脚本",
        )

    def create_control_task(self, beacon_id: str, action: str, payload: dict) -> dict:
        source = f'''PLUGIN = {{"name": "control.{action}", "commands": ["control.{action}"], "platform": "all"}}\n\ndef run(runtime, args):\n    return runtime.control({action!r}, args)\n'''
        return self.create_task(
            beacon_id,
            plugin=f"control.{action}",
            mode="plugin",
            source=source,
            args=payload,
            source_type="control",
            risk="R0",
            display=f"控制: {action}",
        )

    def summary(self) -> dict:
        self._expire_cancel_requests()
        self._expire_execution_deadlines()
        counts = {"total": 0, "queued": 0, "dispatched": 0, "succeeded": 0, "failed": 0, "cancelled": 0, "active": 0}
        for directory in self.store.list_dirs("tasks"):
            record = self.store.read_json(f"tasks/{directory.name}/task.json", default={}) or {}
            if not record:
                continue
            counts["total"] += 1
            status = str(record.get("status") or "unknown")
            if status in counts:
                counts[status] += 1
        counts["active"] = counts["queued"] + counts["dispatched"]
        return counts

    def list_tasks(self, beacon_id: str | None = None, limit: int = 200, compact: bool = False, output_limit: int = 1200) -> list[dict]:
        self._expire_cancel_requests()
        self._expire_execution_deadlines()
        tasks = []
        output_limit = max(0, int(output_limit or 0))
        for directory in self.store.list_dirs("tasks"):
            record = self.store.read_json(f"tasks/{directory.name}/task.json")
            if not record:
                continue
            if beacon_id and record.get("beacon_id") != beacon_id:
                continue
            # Older task records may not have output/error copied into task.json.
            # Merge the persisted result so offline Beacon history remains visible.
            if not record.get("output") and not record.get("error"):
                result = self.store.read_json(f"results/{directory.name}/result.json", default={}) or {}
                if result:
                    record = dict(record)
                    output = str(result.get("output", "") or "")
                    error = str(result.get("error", "") or "")
                    if compact and output_limit and len(output) > output_limit:
                        output = output[:output_limit] + "\n[output truncated in list view]"
                    if compact and output_limit and len(error) > 2000:
                        error = error[:2000] + "\n[error truncated in list view]"
                    record["output"] = output
                    record["error"] = error
                    if not compact:
                        record["result"] = result
            if compact:
                record = dict(record)
                record.pop("result", None)
                for key in ("original_hash", "stripped_hash", "lease_until", "delivery_count", "removed_comment_tokens", "inline_removed_comment_tokens"):
                    record.pop(key, None)
                output = str(record.get("output") or "")
                if output_limit and len(output) > output_limit:
                    record["output"] = output[:output_limit] + "\n[output truncated in list view]"
                error = str(record.get("error") or "")
                if output_limit and len(error) > 2000:
                    record["error"] = error[:2000] + "\n[error truncated in list view]"
            tasks.append(self._public(record))
        tasks.sort(key=lambda item: item.get("created_at", ""), reverse=True)
        return tasks[:max(1, int(limit))]

    def get_task(self, task_id: str) -> dict:
        self._expire_cancel_requests()
        self._expire_execution_deadlines()
        record = self.store.read_json(f"tasks/{task_id}/task.json")
        if not record:
            raise TaskError(f"task not found: {task_id}")
        result = self.store.read_json(f"results/{task_id}/result.json")
        public = self._public(record)
        if result:
            public["result"] = result
            public["output"] = result.get("output", "")
            public["error"] = result.get("error", "")
            if result.get("output_bytes") is not None:
                public["output_bytes"] = result["output_bytes"]
        return public

    def _auto_state_path(self, beacon_id: str) -> str:
        return f"queues/{beacon_id}/auto_state.json"

    def arm_auto_sequence(self, beacon_id: str, tasks: list[dict]) -> dict | None:
        if not tasks:
            return None
        state = {
            "beacon_id": beacon_id,
            "tasks": tasks,
            "index": 0,
            "inflight": None,
            "status": "running",
            "armed_at": now_iso(),
        }
        self.store.write_json(self._auto_state_path(beacon_id), state)
        self.store.event("auto_sequence.armed", {"beacon_id": beacon_id, "tasks": len(tasks)})
        return state

    def auto_mode(self, beacon_id: str) -> bool:
        state = self.store.read_json(self._auto_state_path(beacon_id), default={})
        if state.get("status") != "running":
            return False
        inflight = state.get("inflight")
        if inflight:
            record = self.store.read_json(f"tasks/{inflight}/task.json", default={})
            if record.get("status") in {"succeeded", "failed", "cancelled"} and int(state.get("index", 0)) >= len(state.get("tasks") or []):
                return False
        return True

    def _claim_auto(self, beacon_id: str) -> list[dict] | None:
        state = self.store.read_json(self._auto_state_path(beacon_id), default={})
        if state.get("status") != "running":
            return None
        inflight = state.get("inflight")
        if inflight:
            record = self.store.read_json(f"tasks/{inflight}/task.json", default={})
            if record and record.get("status") not in {"succeeded", "failed", "cancelled"}:
                return []
            state["inflight"] = None
            self.store.write_json(self._auto_state_path(beacon_id), state)
        tasks = state.get("tasks") or []
        index = int(state.get("index", 0))
        if index >= len(tasks):
            state["status"] = "done"
            state["completed_at"] = now_iso()
            self.store.write_json(self._auto_state_path(beacon_id), state)
            self.store.event("auto_sequence.completed", {"beacon_id": beacon_id})
            return None
        template = tasks[index] or {}
        state["index"] = index + 1
        self.store.write_json(self._auto_state_path(beacon_id), state)
        try:
            record = self.create_task(
                beacon_id,
                plugin=str(template.get("plugin") or template.get("command") or ""),
                args=template.get("args") or {},
                display=str(template.get("command") or template.get("plugin") or "auto"),
                risk="R1",
                enqueue=False,
            )
        except Exception as exc:
            self.store.event("auto_sequence.task_failed", {"beacon_id": beacon_id, "error": str(exc)})
            return self._claim_auto(beacon_id)
        task_id = record["id"]
        raw = self.store.read_json(f"tasks/{task_id}/task.json")
        raw["status"] = "dispatched"
        raw["dispatched_at"] = now_iso()
        raw["auto_sequence"] = True
        self.store.write_json(f"tasks/{task_id}/task.json", raw)
        state["inflight"] = task_id
        self.store.write_json(self._auto_state_path(beacon_id), state)
        return [{
            "task_id": task_id,
            "plugin": raw.get("plugin"),
            "mode": raw.get("mode", "plugin"),
            "source": self._adapt_source(beacon_id, raw.get("source", "")),
            "args": raw.get("args", {}),
            "display": raw.get("display", ""),
        }]

    def ack_tasks(self, beacon_id: str, task_ids: list[str]) -> dict:
        """Confirm task delivery and start an execution deadline."""
        acknowledged = []
        with self._lock:
            for task_id in task_ids:
                lease = self._leases.get(str(task_id))
                if not lease or lease.get("beacon_id") != beacon_id:
                    continue
                self._leases.pop(str(task_id), None)
                record = self.store.read_json(f"tasks/{task_id}/task.json", default={})
                if record:
                    timeout_seconds = float(self.EXECUTION_TIMEOUT_SECONDS or 0)
                    record["acknowledged_at"] = now_iso()
                    record["lease_until"] = None
                    if timeout_seconds > 0:
                        deadline = time.time() + timeout_seconds
                        deadline_iso = (datetime.now().astimezone() + timedelta(seconds=timeout_seconds)).isoformat()
                        record["execution_deadline"] = deadline_iso
                        self._execution_deadlines[str(task_id)] = (beacon_id, deadline)
                    else:
                        record.pop("execution_deadline", None)
                        self._execution_deadlines.pop(str(task_id), None)
                    self.store.write_json(f"tasks/{task_id}/task.json", record)
                acknowledged.append(str(task_id))
        return {"acknowledged": acknowledged, "count": len(acknowledged)}

    def _expire_execution_deadlines(self) -> None:
        now = time.time()
        for task_id, item in list(self._execution_deadlines.items()):
            beacon_id, deadline = item
            if deadline > now:
                continue
            self._execution_deadlines.pop(task_id, None)
            with self._lock:
                record = self.store.read_json(f"tasks/{task_id}/task.json", default={})
                if not record or record.get("status") in {"succeeded", "failed", "cancelled"}:
                    continue
                record["status"] = "failed"
                record["error"] = "execution timed out after beacon ACK"
                record["finished_at"] = now_iso()
                record["lease_until"] = None
                self.store.write_json(f"tasks/{task_id}/task.json", record)
                self.store.event("task.execution_timeout", {"task_id": task_id, "beacon_id": beacon_id})

    def _append_queue_entry(self, beacon_id: str, task_id: str, created_at: str | None = None) -> None:
        queue_rel = f"queues/{beacon_id}/pending.jsonl"
        existing = {str(item.get("task_id")) for item in self.store.iter_jsonl(queue_rel)}
        if task_id not in existing:
            self.store.append_jsonl(queue_rel, {"task_id": task_id, "created_at": created_at or now_iso()})

    def _expire_leases(self, beacon_id: str) -> None:
        now = time.time()
        for task_id, lease in list(self._leases.items()):
            if lease.get("beacon_id") != beacon_id or float(lease.get("expires_at", 0)) > now:
                continue
            record = self.store.read_json(f"tasks/{task_id}/task.json", default={})
            if not record or record.get("status") in {"succeeded", "failed", "cancelled"}:
                self._leases.pop(task_id, None)
                continue
            record["status"] = "queued"
            record["lease_until"] = None
            record["requeued_at"] = now_iso()
            self.store.write_json(f"tasks/{task_id}/task.json", record)
            self._leases.pop(task_id, None)
            self._append_queue_entry(beacon_id, task_id, record.get("created_at"))
            self.store.event("task.lease_expired", {"task_id": task_id, "beacon_id": beacon_id})

    def claim_tasks(self, beacon_id: str, limit: int = 8) -> list[dict]:
        with self._lock:
            auto = self._claim_auto(beacon_id)
            if auto is not None:
                return auto
            self._expire_leases(beacon_id)
            queue_rel = f"queues/{beacon_id}/pending.jsonl"
            entries = list(self.store.iter_jsonl(queue_rel))
            if not entries:
                return []
            selected = []
            remaining = []
            seen = set()
            for entry in entries:
                task_id = str(entry.get("task_id", ""))
                if not task_id or task_id in seen:
                    continue
                seen.add(task_id)
                record = self.store.read_json(f"tasks/{task_id}/task.json", default={})
                if not record or record.get("status") != "queued":
                    continue
                if len(selected) < limit:
                    selected.append(entry)
                else:
                    remaining.append(entry)
            queue_path = self.store.path(queue_rel)
            queue_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = queue_path.with_suffix(".jsonl.tmp")
            with tmp.open("w", encoding="utf-8") as fh:
                for entry in remaining:
                    fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            import os

            os.replace(tmp, queue_path)
            claimed = []
            for entry in selected:
                task_id = entry["task_id"]
                record = self.store.read_json(f"tasks/{task_id}/task.json")
                if not record or record.get("status") != "queued":
                    continue
                record["status"] = "dispatched"
                record["dispatched_at"] = now_iso()
                record["delivery_count"] = int(record.get("delivery_count", 0)) + 1
                record["lease_until"] = (datetime.now().astimezone() + timedelta(seconds=self.TASK_LEASE_SECONDS)).isoformat()
                self.store.write_json(f"tasks/{task_id}/task.json", record)
                self._leases[task_id] = {
                    "beacon_id": beacon_id,
                    "expires_at": time.time() + self.TASK_LEASE_SECONDS,
                    "delivery_count": record["delivery_count"],
                }
                claimed.append(
                    {
                        "task_id": task_id,
                        "plugin": record.get("plugin"),
                        "mode": record.get("mode", "plugin"),
                        "source": self._adapt_source(beacon_id, record.get("source", "")),
                        "args": record.get("args", {}),
                        "display": record.get("display", ""),
                    }
                )
                self.store.event("task.dispatched", {"task_id": task_id, "beacon_id": beacon_id})
            return claimed

    def _validate_result_writer(self, task_id: str, record: dict, beacon_id: str | None) -> None:
        if not record:
            raise TaskError(f"task not found: {task_id}")
        # Internal test/direct callers may omit beacon_id; transport_poll always
        # supplies it, so network-originated results always enforce ownership.
        if beacon_id is None:
            return
        if str(record.get("beacon_id", "")) != str(beacon_id):
            raise TaskError("task belongs to another beacon")
        if str(record.get("status", "")) not in {"dispatched", "cancel_requested"}:
            raise TaskError(f"task is not accepting results: {record.get('status', 'unknown')}")
        lease = self._leases.get(task_id)
        if lease and beacon_id is not None and str(lease.get("beacon_id", "")) != str(beacon_id):
            raise TaskError("result lease belongs to another beacon")

    def record_result_chunk(self, task_id: str, chunk_index: int, chunk_total: int, chunk_b64: str, chunk_hash: str = "", beacon_id: str | None = None) -> dict:
        with self._lock:
            record = self.store.read_json(f"tasks/{task_id}/task.json")
            self._validate_result_writer(task_id, record, beacon_id)
            if chunk_total < 1 or chunk_total > self.MAX_RESULT_CHUNKS or chunk_index < 0 or chunk_index >= chunk_total:
                raise TaskError("invalid result chunk index or total")
            try:
                raw = base64.b64decode(chunk_b64, validate=True)
            except Exception as exc:
                raise TaskError("invalid result chunk encoding") from exc
            if len(raw) > self.MAX_RESULT_CHUNK_BYTES:
                raise TaskError("result chunk too large")
            chunks_dir = self.store.path(f"results/{task_id}/chunks")
            chunks_dir.mkdir(parents=True, exist_ok=True)
            existing = list(chunks_dir.glob("*.part"))
            total_size = sum(item.stat().st_size for item in existing)
            if total_size + len(raw) > self.MAX_RESULT_TOTAL_BYTES:
                raise TaskError("result too large")
            (chunks_dir / f"{chunk_index:06d}.part").write_bytes(raw)
            if len(list(chunks_dir.glob("*.part"))) < chunk_total:
                return {"complete": False, "received": len(list(chunks_dir.glob("*.part"))), "total": chunk_total}
            assembled = b"".join((chunks_dir / f"{i:06d}.part").read_bytes() for i in range(chunk_total))
            if chunk_hash and hashlib.sha256(assembled).hexdigest() != chunk_hash:
                shutil.rmtree(chunks_dir, ignore_errors=True)
                raise TaskError("result chunk hash mismatch")
            try:
                payload = json.loads(assembled.decode("utf-8"))
            except Exception as exc:
                shutil.rmtree(chunks_dir, ignore_errors=True)
                raise TaskError("invalid result chunk payload") from exc
            if not isinstance(payload, dict):
                shutil.rmtree(chunks_dir, ignore_errors=True)
                raise TaskError("result chunk payload must be a JSON object")
            result = self.record_result(
                task_id,
                output=str(payload.get("output", "")),
                error=str(payload.get("error", "")),
                data=payload.get("data"),
                beacon_id=beacon_id,
            )
            shutil.rmtree(chunks_dir, ignore_errors=True)
            return {"complete": True, "result": result}

    def record_result(self, task_id: str, output: str, error: str = "", data: Any = None, artifact: dict | None = None, beacon_id: str | None = None) -> dict:
        with self._lock:
            return self._record_result_locked(task_id, output, error, data, artifact, beacon_id)

    def _record_result_locked(self, task_id: str, output: str, error: str = "", data: Any = None, artifact: dict | None = None, beacon_id: str | None = None) -> dict:
        record = self.store.read_json(f"tasks/{task_id}/task.json")
        self._validate_result_writer(task_id, record, beacon_id)
        plugin_error = ""
        if isinstance(data, dict):
            if data.get("ok") is False:
                plugin_error = str(data.get("error") or "plugin reported failure")
            elif data.get("error"):
                plugin_error = str(data.get("error"))
        effective_error = error or plugin_error
        status = "cancelled" if effective_error == "cancelled" else ("failed" if effective_error else "succeeded")
        result = {
            "task_id": task_id,
            "beacon_id": record.get("beacon_id"),
            "status": status,
            "output": output,
            "error": effective_error,
            "data": data,
            "artifact": artifact,
            "output_bytes": len(output.encode("utf-8")),
            "received_at": now_iso(),
        }
        self.store.write_json(f"results/{task_id}/result.json", result)
        record["status"] = result["status"]
        record["finished_at"] = result["received_at"]
        record["output"] = output
        record["error"] = effective_error
        record["lease_until"] = None
        self.store.write_json(f"tasks/{task_id}/task.json", record)
        self._leases.pop(task_id, None)
        self._execution_deadlines.pop(task_id, None)
        self.store.event(
            "task.result_received",
            {"task_id": task_id, "beacon_id": record.get("beacon_id"), "status": record["status"], "bytes": result["output_bytes"]},
        )
        return result

    def purge_queued(self, beacon_id: str) -> dict:
        """Cancel tasks that are still waiting in this Beacon's execution queue.

        Tasks already dispatched to the Beacon are deliberately untouched.
        """
        with self._lock:
            for task_id, lease in list(self._leases.items()):
                if lease.get("beacon_id") != beacon_id:
                    continue
                record = self.store.read_json(f"tasks/{task_id}/task.json", default={})
                if record.get("status") == "queued":
                    self._leases.pop(task_id, None)
            cancelled = []
            for directory in self.store.list_dirs("tasks"):
                record = self.store.read_json(f"tasks/{directory.name}/task.json")
                if not record or record.get("beacon_id") != beacon_id or record.get("status") != "queued":
                    continue
                record["status"] = "cancelled"
                record["finished_at"] = now_iso()
                record["error"] = "cancelled by emergency queue stop"
                self.store.write_json(f"tasks/{record['id']}/task.json", record)
                cancelled.append(record["id"])
            queue_path = self.store.path(f"queues/{beacon_id}/pending.jsonl")
            queue_path.parent.mkdir(parents=True, exist_ok=True)
            queue_path.write_text("", encoding="utf-8")
            auto_path = self._auto_state_path(beacon_id)
            auto_state = self.store.read_json(auto_path, default=None)
            if auto_state:
                auto_state["status"] = "stopped"
                auto_state["tasks"] = []
                auto_state["index"] = 0
                auto_state["inflight"] = None
                auto_state["stopped_at"] = now_iso()
                self.store.write_json(auto_path, auto_state)
            self.store.event("task.queue_purged", {"beacon_id": beacon_id, "cancelled": len(cancelled), "cancelled_task_ids": cancelled})
            return {
                "beacon_id": beacon_id,
                "cancelled_count": len(cancelled),
                "cancelled_task_ids": cancelled,
                "cleared_queue": True,
                "dispatched_untouched": True,
            }

    def _remove_pending_task(self, beacon_id: str, task_id: str) -> None:
        queue_rel = f"queues/{beacon_id}/pending.jsonl"
        queue_path = self.store.path(queue_rel)
        if not queue_path.exists():
            return
        entries = [item for item in self.store.iter_jsonl(queue_rel) if str(item.get("task_id", "")) != str(task_id)]
        tmp = queue_path.with_suffix(".jsonl.tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            for entry in entries:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        import os
        os.replace(tmp, queue_path)

    def _expire_cancel_requests(self) -> None:
        now = time.time()
        if now - self._last_cancel_scan < 30.0:
            return
        self._last_cancel_scan = now
        for directory in self.store.list_dirs("tasks"):
            record = self.store.read_json(f"tasks/{directory.name}/task.json", default={})
            if record.get("status") != "cancel_requested":
                continue
            requested = record.get("cancel_requested_at")
            try:
                age = now - datetime.fromisoformat(str(requested)).timestamp()
            except Exception:
                age = 0
            if age < 300:
                continue
            record["status"] = "cancelled"
            record["finished_at"] = now_iso()
            record["error"] = "cancel request timed out"
            self.store.write_json(f"tasks/{directory.name}/task.json", record)
            self.store.event("task.cancel_timeout", {"task_id": directory.name, "beacon_id": record.get("beacon_id")})

    def cancel_task(self, task_id: str) -> dict:
        with self._lock:
            record = self.store.read_json(f"tasks/{task_id}/task.json")
            if not record:
                raise TaskError(f"task not found: {task_id}")
            status = str(record.get("status", ""))
            if status in {"succeeded", "failed", "cancelled"}:
                return {"task": self._public(record), "idempotent": True}
            if status == "cancel_requested":
                return {"task": self._public(record), "idempotent": True}
            beacon_id = record["beacon_id"]
            if status == "queued":
                record["status"] = "cancelled"
                record["finished_at"] = now_iso()
                record["error"] = "cancelled while queued"
                self.store.write_json(f"tasks/{task_id}/task.json", record)
                self._remove_pending_task(beacon_id, task_id)
                self.store.event("task.cancelled", {"task_id": task_id, "beacon_id": beacon_id, "queued": True})
                return {"task": self._public(record), "queued": True, "idempotent": False}
            control = self.create_control_task(beacon_id, "cancel_task", {"task_id": task_id})
            record["status"] = "cancel_requested"
            record["cancel_requested_at"] = now_iso()
            self.store.write_json(f"tasks/{task_id}/task.json", record)
            self._execution_deadlines.pop(task_id, None)
            self.store.event("task.cancel_requested", {"task_id": task_id, "beacon_id": beacon_id, "control_task": control["id"]})
            return {"task": self._public(record), "control_task": control, "idempotent": False}

    def wait_for_task(self, task_id: str, timeout: float = 30.0, poll: float = 0.2) -> dict | None:
        deadline = time.time() + timeout
        while time.time() < deadline:
            record = self.store.read_json(f"tasks/{task_id}/task.json")
            if record and record.get("status") in {"succeeded", "failed", "cancelled"}:
                return self.get_task(task_id)
            time.sleep(poll)
        return None

    @staticmethod
    def _public(record: dict) -> dict:
        return {k: v for k, v in record.items() if k != "source"}
