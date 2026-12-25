from __future__ import annotations

import ast
import hashlib
import importlib.util
import os
from pathlib import Path
from typing import Any

from .code_sanitizer import strip_comments
from .plugin_help import get_plugin_help, resolve_plugin_help
from .plugin_help_files import HelpFileError, delete_help_file, load_help_file, save_help_file, sidecar_path


class PluginError(Exception):
    pass


class PluginLoader:
    def __init__(self, root: Path):
        self.root = Path(root)
        self.dirs = {
            "implant": self.root / "implant_plugins",
            "server": self.root / "server_plugins",
            "transport": self.root / "transport_plugins",
        }
        for path in self.dirs.values():
            path.mkdir(parents=True, exist_ok=True)
        self._modules: dict[tuple[str, str], Any] = {}
        self.errors: dict[str, str] = {}

    @staticmethod
    def _compact_quick_for_snapshot(quick_items: list[dict]) -> list[dict]:
        compact: list[dict] = []
        for quick in quick_items or []:
            if not isinstance(quick, dict) or quick.get("enabled") is False:
                continue
            item: dict = {}
            module = str(quick.get("module") or "other")
            item["module"] = module
            module_label = str(quick.get("module_label") or "")
            if module_label and module_label != module:
                item["module_label"] = module_label
            item["label"] = str(quick.get("label") or "")
            if quick.get("description"):
                item["description"] = str(quick["description"])
            order = quick.get("order", 100)
            if order not in (None, "", 100, 100.0):
                item["order"] = order
            item["command_template"] = str(quick.get("command_template") or "")
            params: list[dict] = []
            for param in quick.get("params") or []:
                if not isinstance(param, dict):
                    continue
                pitem: dict = {"name": str(param.get("name") or "")}
                if not pitem["name"]:
                    continue
                label = str(param.get("label") or "")
                if label and label != pitem["name"]:
                    pitem["label"] = label
                if param.get("hint") or param.get("description"):
                    pitem["hint"] = str(param.get("hint") or param.get("description"))
                ptype = str(param.get("type") or "text")
                if ptype != "text":
                    pitem["type"] = ptype
                if param.get("required"):
                    pitem["required"] = True
                default = param.get("default", False if ptype == "checkbox" else "")
                if default not in ("", False, None):
                    pitem["default"] = default
                if param.get("placeholder"):
                    pitem["placeholder"] = str(param["placeholder"])
                if param.get("options"):
                    pitem["options"] = param["options"]
                if param.get("default_from"):
                    pitem["default_from"] = str(param["default_from"])
                default_quote = "none" if ptype in {"number", "checkbox", "select"} else "auto"
                quote = str(param.get("quote") or default_quote)
                if quote != default_quote:
                    pitem["quote"] = quote
                if param.get("omit_if_empty"):
                    pitem["omit_if_empty"] = True
                if param.get("prefix"):
                    pitem["prefix"] = str(param["prefix"])
                if param.get("suffix"):
                    pitem["suffix"] = str(param["suffix"])
                task_arg = str(param.get("task_arg") or "")
                if task_arg and task_arg != pitem["name"]:
                    pitem["task_arg"] = task_arg
                params.append(pitem)
            if params:
                item["params"] = params
            if quick.get("fixed_args"):
                item["fixed_args"] = quick["fixed_args"]
            compact.append(item)
        return compact

    def _path(self, kind: str, name: str) -> Path:
        if kind not in self.dirs:
            raise PluginError(f"unknown plugin kind: {kind}")
        safe_name = name.replace("\\", "/")
        path = (self.dirs[kind] / safe_name).resolve()
        if self.dirs[kind].resolve() not in path.parents:
            raise PluginError("plugin path escapes plugin directory")
        return path

    def list(self, kind: str | None = None, include_source: bool = False, compact: bool = False) -> list[dict]:
        kinds = [kind] if kind else list(self.dirs)
        result = []
        for current_kind in kinds:
            for path in sorted(self.dirs[current_kind].rglob("*.py")):
                if path.name.startswith("_"):
                    continue
                rel = path.relative_to(self.dirs[current_kind]).as_posix()
                try:
                    source = path.read_text(encoding="utf-8", errors="replace")
                except Exception as exc:
                    result.append({
                        "kind": current_kind,
                        "name": rel[:-3],
                        "file": rel,
                        "path": str(path),
                        "hash": "",
                        "error": str(exc),
                        "display_name": rel,
                    })
                    continue
                meta = {
                    "kind": current_kind,
                    "name": rel[:-3],
                    "file": rel,
                    "path": str(path),
                    "hash": hashlib.sha256(source.encode()).hexdigest(),
                    "error": self.errors.get(f"{current_kind}:{rel}"),
                }
                if include_source:
                    meta["source"] = source
                try:
                    sanitized = strip_comments(source, filename=str(path))
                    meta["stripped_hash"] = sanitized.stripped_hash
                    meta["removed_comment_tokens"] = sanitized.removed_tokens
                except Exception as exc:
                    meta["error"] = str(exc)
                manifest = self._extract_manifest(source)
                if manifest:
                    meta["manifest"] = manifest
                    meta["display_name"] = manifest.get("name", rel)
                    meta["platform"] = manifest.get("platform", "all")
                    meta["commands"] = manifest.get("commands", [])
                    meta["risk"] = manifest.get("risk", "R1")
                else:
                    meta["display_name"] = rel
                # Help is server-side metadata only; it is never included in
                # the source delivered to an implant.  Co-located
                # <plugin>.help.json files take precedence over the legacy
                # central catalog.
                help_data = get_plugin_help(current_kind, rel[:-3], manifest or {}, plugin_path=path)
                meta["help"] = help_data
                meta["quick"] = list(help_data.get("quick") or [])
                meta["help_source"] = help_data.get("help_source") or help_data.get("source") or "auto_fallback"
                if compact:
                    compact_meta = {key: meta[key] for key in ("kind", "name", "display_name", "platform", "commands", "risk", "error") if key in meta and meta[key] not in (None, "")}
                    compact_quick = self._compact_quick_for_snapshot(meta["quick"])
                    if compact_quick:
                        compact_meta["quick"] = compact_quick
                    if help_data.get("help_valid") is False:
                        compact_meta["help_valid"] = False
                    meta = compact_meta
                result.append(meta)
        return result

    def help(self, query: str = "", kind: str | None = None, platform: str = "") -> dict:
        return resolve_plugin_help(self.list(kind=kind), query=query, platform=platform, kind=kind)

    def delete(self, kind: str, name: str) -> dict:
        safe_name = name.strip().replace("\\", "/")
        if safe_name.endswith(".py"):
            safe_name = safe_name[:-3]
        path = self._path(kind, safe_name + ".py")
        if not path.exists():
            raise PluginError(f"plugin not found: {kind}/{safe_name}")
        self._modules.pop(self._module_key(kind, path), None)
        path.unlink()
        try:
            delete_help_file(path)
        except Exception:
            pass
        return {"kind": kind, "name": safe_name, "deleted": True}

    def _extract_manifest(self, source: str) -> dict | None:
        try:
            tree = ast.parse(source)
            for node in tree.body:
                if isinstance(node, ast.Assign) and len(node.targets) == 1:
                    target = node.targets[0]
                    if isinstance(target, ast.Name) and target.id == "PLUGIN":
                        value = ast.literal_eval(node.value)
                        return value if isinstance(value, dict) else None
        except Exception as exc:
            key = f"manifest:{hashlib.sha256(source.encode()).hexdigest()[:12]}"
            self.errors[key] = str(exc)
        return None


    def create(self, kind: str, name: str, source: str | None = None, command: str = "", overwrite: bool = False, platform: str = "") -> dict:
        if kind not in {"implant", "server", "transport"}:
            raise PluginError(f"unsupported plugin kind: {kind}")
        if not name or not name.strip():
            raise PluginError("plugin name is required")
        safe_name = name.strip().replace("\\", "/")
        if safe_name.endswith(".py"):
            safe_name = safe_name[:-3]
        path = self._path(kind, safe_name + ".py")
        if path.exists() and not overwrite:
            raise PluginError(f"plugin already exists: {kind}/{safe_name}")
        if source is None or not str(source).strip():
            source = self.template(kind, safe_name, command, platform)
        result = self.save_source(kind, safe_name, source)
        result["name"] = safe_name
        result["file"] = (safe_name + ".py").replace("\\", "/")
        return result

    def template(self, kind: str, name: str, command: str = "", platform: str = "") -> str:
        stem = name.split("/")[-1]
        command = command.strip() or f"{'plugin' if kind == 'implant' else 'server'}.{stem.replace('-', '_')}"
        display = stem.replace("_", " ").replace("-", " ")
        if kind == "implant":
            return f"""PLUGIN = {{
    "name": "{display}",
    "commands": ["{command}"],
    "platform": "{platform or 'all'}",
    "risk": "R1",
    "description": "new implant plugin",
    "write_disk": False,
}}


def run(runtime, args):
    runtime.emit("hello from {command}")
    return {{"ok": True, "command": "{command}", "args": args}}
"""
        if kind == "server":
            return f"""PLUGIN = {{
    "name": "{display}",
    "commands": ["{command}"],
    "platform": "all",
    "risk": "R0",
    "description": "new server plugin",
}}


def handle(runtime, args):
    return {{"ok": True, "command": "{command}", "args": args}}
"""
        return f"""PLUGIN = {{
    "name": "{display}",
    "commands": ["{command}"],
    "platform": "all",
    "risk": "R1",
    "description": "new transport plugin",
}}


async def start(runtime, record):
    raise NotImplementedError("implement transport listener")


async def stop(handle):
    return None
"""


    def read_source(self, kind: str, name: str) -> str:
        path = self._path(kind, name if name.endswith(".py") else name + ".py")
        if not path.exists():
            raise PluginError(f"plugin not found: {kind}/{name}")
        return path.read_text(encoding="utf-8", errors="replace")

    def save_source(self, kind: str, name: str, source: str) -> dict:
        path = self._path(kind, name if name.endswith(".py") else name + ".py")
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            import ast
            ast.parse(source, filename=str(path))
            manifest = self._extract_manifest(source)
        except Exception as exc:
            raise PluginError(f"invalid plugin source: {exc}") from exc
        if not isinstance(manifest, dict) or not manifest.get("commands"):
            raise PluginError("plugin source must define a PLUGIN manifest with commands")
        result = strip_comments(source, filename=str(path))
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(source, encoding="utf-8")
        os.replace(tmp, path)
        if kind == "implant":
            self._modules.pop(self._module_key(kind, path), None)
            return {
                "kind": kind,
                "name": path.relative_to(self.dirs[kind]).with_suffix("").as_posix(),
                "file": path.relative_to(self.dirs[kind]).as_posix(),
                "stripped_hash": result.stripped_hash,
                "reloaded": True,
                "validation": "syntax-ok",
            }
        self.reload(kind, name)
        return {
            "kind": kind,
            "name": path.stem,
            "file": path.relative_to(self.dirs[kind]).as_posix(),
            "stripped_hash": result.stripped_hash,
            "reloaded": True,
        }

    def _module_key(self, kind: str, path: Path) -> tuple[str, str]:
        return kind, path.relative_to(self.dirs[kind]).with_suffix("").as_posix()

    def load_module(self, kind: str, name: str):
        path = self._path(kind, name if name.endswith(".py") else name + ".py")
        if not path.exists():
            raise PluginError(f"plugin not found: {kind}/{name}")
        key = self._module_key(kind, path)
        if key in self._modules:
            return self._modules[key]
        module_name = f"pyexec2_{kind}_{path.stem}_{abs(hash(str(path)))}"
        spec = importlib.util.spec_from_file_location(module_name, path)
        if spec is None or spec.loader is None:
            raise PluginError(f"cannot load plugin {path}")
        module = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            self.errors[f"{kind}:{path.stem}"] = str(exc)
            raise PluginError(f"failed to load {kind}/{name}: {exc}") from exc
        manifest = getattr(module, "PLUGIN", None)
        if not isinstance(manifest, dict):
            raise PluginError(f"{kind}/{name} missing PLUGIN manifest")
        self._modules[key] = module
        return module

    def reload(self, kind: str, name: str):
        stem = name if not name.endswith(".py") else name[:-3]
        path = self._path(kind, stem + ".py")
        self._modules.pop(self._module_key(kind, path), None)
        if kind == "implant":
            # Implant plugins execute on targets, not on the server. Validate
            # syntax and manifest, but never import them here.
            source = self.read_source(kind, stem)
            sanitized = strip_comments(source, filename=stem)
            manifest = self._extract_manifest(source)
            if manifest is None:
                raise PluginError(f"implant plugin {stem} missing PLUGIN manifest")
            return {"kind": kind, "name": stem, "reloaded": True, "stripped_hash": sanitized.stripped_hash}
        return self.load_module(kind, name)

    def reload_all(self):
        errors = {}
        for kind in self.dirs:
            for path in self.dirs[kind].rglob("*.py"):
                if path.name.startswith("_"):
                    continue
                name = path.relative_to(self.dirs[kind]).as_posix()[:-3]
                try:
                    self.reload(kind, name)
                except Exception as exc:
                    errors[f"{kind}:{name}"] = str(exc)
        self.errors.update(errors)
        return errors


    def _plugin_path_and_manifest(self, kind: str, name: str) -> tuple[Path, str, dict]:
        clean = str(name or "").strip().replace("\\", "/")
        if clean.endswith(".py"):
            clean = clean[:-3]
        path = self._path(kind, clean + ".py")
        if not path.exists():
            raise PluginError(f"plugin not found: {kind}/{clean}")
        source = path.read_text(encoding="utf-8", errors="replace")
        manifest = self._extract_manifest(source) or {}
        return path, clean, manifest

    def _draft_help_json(self, kind: str, name: str, manifest: dict, help_data: dict) -> str:
        import json
        args = []
        for item in help_data.get("args") or []:
            if not isinstance(item, dict):
                continue
            entry = {
                "name": str(item.get("name") or ""),
                "description": str(item.get("description") or item.get("hint") or ""),
                "required": bool(item.get("required", False)),
            }
            if item.get("type"):
                entry["type"] = item.get("type")
            if entry["name"]:
                args.append(entry)
        draft = {
            "schema": 1,
            "summary": str(help_data.get("summary") or ""),
            "usage": str(help_data.get("usage") or ""),
            "notes": str(help_data.get("notes") or ""),
            "args": args,
            "examples": [str(item) for item in (help_data.get("examples") or [])],
            "quick": list(help_data.get("quick") or []),
        }
        return json.dumps(draft, ensure_ascii=False, indent=2) + "\n"

    def help_detail(self, kind: str, name: str) -> dict:
        path, clean, manifest = self._plugin_path_and_manifest(kind, name)
        sidecar = load_help_file(path, manifest)
        help_data = get_plugin_help(kind, clean, manifest, plugin_path=path)
        raw = ""
        if sidecar and isinstance(sidecar.get("raw"), str):
            raw = sidecar["raw"]
        if not raw:
            raw = self._draft_help_json(kind, clean, manifest, help_data)
        return {
            "kind": kind,
            "name": clean,
            "help": help_data,
            "help_raw": raw,
            "help_path": str(sidecar_path(path)),
            "help_source": help_data.get("help_source") or help_data.get("source") or "auto_fallback",
            "help_valid": help_data.get("help_valid", True),
            "help_error": help_data.get("help_error", ""),
            "help_exists": bool(sidecar and sidecar.get("exists")),
            "quick": list(help_data.get("quick") or []),
            "manifest": manifest,
        }

    def save_help(self, kind: str, name: str, help_payload: Any) -> dict:
        path, clean, manifest = self._plugin_path_and_manifest(kind, name)
        try:
            save_help_file(path, help_payload, manifest)
        except HelpFileError as exc:
            raise PluginError(str(exc)) from exc
        return self.help_detail(kind, clean)

    def reset_help(self, kind: str, name: str) -> dict:
        path, clean, _manifest = self._plugin_path_and_manifest(kind, name)
        removed = delete_help_file(path)
        detail = self.help_detail(kind, clean)
        detail["removed"] = removed
        return detail
