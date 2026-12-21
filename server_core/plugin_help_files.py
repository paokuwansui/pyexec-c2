from __future__ import annotations

import json
import os
import re
import threading
from pathlib import Path
from typing import Any

HELP_SCHEMA_VERSION = 1
MAX_HELP_BYTES = 64 * 1024
_ARG_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")

ARG_TYPES = {"text", "number", "select", "textarea", "checkbox", "path"}
QUOTE_MODES = {"none", "auto", "shell", "posix", "windows"}
DEFAULT_FROM_VALUES = {"", "cwd"}

_CACHE: dict[str, dict[str, Any]] = {}
_CACHE_LOCK = threading.RLock()


class HelpFileError(ValueError):
    pass


def sidecar_path(plugin_path: Path | str) -> Path:
    path = Path(plugin_path)
    if path.suffix == ".py":
        return path.with_name(path.stem + ".help.json")
    return path.with_name(path.name + ".help.json")


def _text(value: Any, field: str, default: str = "") -> str:
    if value is None:
        return default
    if isinstance(value, (dict, list)):
        raise HelpFileError(f"{field} must be a string")
    return str(value).strip()


def _normalize_options(raw: Any, field: str) -> list[dict[str, str]]:
    if raw is None or raw == "":
        return []
    if not isinstance(raw, list):
        raise HelpFileError(f"{field} must be a list")
    options: list[dict[str, str]] = []
    for index, item in enumerate(raw):
        if isinstance(item, dict):
            value = str(item.get("value", "")).strip()
            label = str(item.get("label", value)).strip() or value
        else:
            value = str(item).strip()
            label = value
        if not value:
            raise HelpFileError(f"{field}[{index}] value cannot be empty")
        options.append({"value": value, "label": label})
    return options


def _normalize_arg(raw: Any, index: int, prefix: str = "args") -> dict[str, Any]:
    where = f"{prefix}[{index}]"
    if not isinstance(raw, dict):
        raise HelpFileError(f"{where} must be an object")
    name = str(raw.get("name") or "").strip()
    if not name or not _ARG_NAME_RE.match(name):
        raise HelpFileError(f"{where}.name must be a valid identifier")
    arg_type = str(raw.get("type") or "text").strip().lower()
    if arg_type not in ARG_TYPES:
        raise HelpFileError(f"{where}.type must be one of: {', '.join(sorted(ARG_TYPES))}")
    description = _text(raw.get("description") or raw.get("hint") or "", f"{where}.description")
    label = _text(raw.get("label", name), f"{where}.label") or name
    required = bool(raw.get("required", False))
    default = raw.get("default", False if arg_type == "checkbox" else "")
    if arg_type == "checkbox":
        default = bool(default)
    elif default is None:
        default = ""
    else:
        default = str(default)
    options = _normalize_options(raw.get("options"), f"{where}.options")
    if arg_type == "select" and not options:
        raise HelpFileError(f"{where}.options is required for select")
    if arg_type == "select" and default and options:
        if not any(option["value"] == str(default) for option in options):
            raise HelpFileError(f"{where}.default must be one of options")
    default_from = str(raw.get("default_from") or "").strip().lower()
    if default_from not in DEFAULT_FROM_VALUES:
        raise HelpFileError(f"{where}.default_from must be empty or cwd")
    return {
        "name": name,
        "label": label,
        "description": description,
        "hint": description,
        "type": arg_type,
        "required": required,
        "default": default,
        "placeholder": _text(raw.get("placeholder", ""), f"{where}.placeholder"),
        "options": options,
        "default_from": default_from,
    }


def _normalize_quick_param(raw: Any, index: int, args_by_name: dict[str, dict[str, Any]], quick_where: str) -> dict[str, Any]:
    where = f"{quick_where}.params[{index}]"
    if not isinstance(raw, dict):
        raise HelpFileError(f"{where} must be an object")
    from_arg = str(raw.get("from_arg") or raw.get("arg") or "").strip()
    base: dict[str, Any] = {}
    if from_arg:
        if from_arg not in args_by_name:
            raise HelpFileError(f"{where}.from_arg references unknown arg: {from_arg}")
        base = args_by_name[from_arg]
    name = str(raw.get("name") or from_arg or "").strip()
    if not name or not _ARG_NAME_RE.match(name):
        raise HelpFileError(f"{where}.name must be a valid identifier")
    merged = dict(base)
    merged.update(raw)
    arg_type = str(merged.get("type") or "text").strip().lower()
    if arg_type not in ARG_TYPES:
        raise HelpFileError(f"{where}.type must be one of: {', '.join(sorted(ARG_TYPES))}")
    description = _text(merged.get("hint", merged.get("description", "")), f"{where}.hint")
    default = merged.get("default", False if arg_type == "checkbox" else "")
    if arg_type == "checkbox":
        default = bool(default)
    elif default is None:
        default = ""
    else:
        default = str(default)
    options = _normalize_options(merged.get("options"), f"{where}.options")
    if arg_type == "select" and not options:
        raise HelpFileError(f"{where}.options is required for select")
    if arg_type == "select" and default and options:
        if not any(option["value"] == str(default) for option in options):
            raise HelpFileError(f"{where}.default must be one of options")
    default_quote = "none" if arg_type in {"number", "checkbox", "select"} else "auto"
    quote = str(merged.get("quote") or default_quote).strip().lower()
    if quote == "shell":
        quote = "auto"
    if quote not in QUOTE_MODES:
        raise HelpFileError(f"{where}.quote must be one of: none, auto, posix, windows")
    default_from = str(merged.get("default_from") or "").strip().lower()
    if default_from not in DEFAULT_FROM_VALUES:
        raise HelpFileError(f"{where}.default_from must be empty or cwd")
    task_arg = str(raw.get("task_arg") or name).strip()
    if not task_arg or not _ARG_NAME_RE.match(task_arg):
        raise HelpFileError(f"{where}.task_arg must be a valid identifier")
    return {
        "name": name,
        "task_arg": task_arg,
        "label": _text(merged.get("label", name), f"{where}.label") or name,
        "hint": description,
        "description": description,
        "type": arg_type,
        "required": bool(merged.get("required", False)),
        "default": default,
        "placeholder": _text(merged.get("placeholder", ""), f"{where}.placeholder"),
        "options": options,
        "default_from": default_from,
        "quote": quote,
        "omit_if_empty": bool(merged.get("omit_if_empty", False)),
        "prefix": str(merged.get("prefix") or ""),
        "suffix": str(merged.get("suffix") or ""),
    }


def _normalize_quick(raw: Any, index: int, args_by_name: dict[str, dict[str, Any]]) -> dict[str, Any]:
    where = f"quick[{index}]"
    if not isinstance(raw, dict):
        raise HelpFileError(f"{where} must be an object")
    label = _text(raw.get("label"), f"{where}.label")
    if not label:
        raise HelpFileError(f"{where}.label is required")
    template = _text(raw.get("command_template", raw.get("template", "")), f"{where}.command_template")
    if not template:
        raise HelpFileError(f"{where}.command_template is required")
    raw_params = raw.get("params") or []
    if not isinstance(raw_params, list):
        raise HelpFileError(f"{where}.params must be a list")
    params: list[dict[str, Any]] = []
    seen: set[str] = set()
    for pindex, item in enumerate(raw_params):
        param = _normalize_quick_param(item, pindex, args_by_name, where)
        if param["name"] in seen:
            raise HelpFileError(f"{where}.params contains duplicate name: {param['name']}")
        seen.add(param["name"])
        params.append(param)
    placeholders = set(_PLACEHOLDER_RE.findall(template))
    unknown = sorted(placeholders - seen)
    if unknown:
        raise HelpFileError(f"{where}.command_template references undeclared params: {', '.join(unknown)}")
    try:
        order_value = float(raw.get("order", 100))
    except (TypeError, ValueError):
        order_value = 100.0
    module = re.sub(r"[^a-z0-9_-]", "_", str(raw.get("module") or "other").strip().lower()) or "other"
    module_label = _text(raw.get("module_label", module), f"{where}.module_label") or module
    raw_fixed = raw.get("fixed_args") or {}
    if not isinstance(raw_fixed, dict):
        raise HelpFileError(f"{where}.fixed_args must be an object")
    fixed_args = {str(key).strip(): value for key, value in raw_fixed.items() if str(key).strip()}
    return {
        "enabled": bool(raw.get("enabled", True)),
        "module": module,
        "module_label": module_label,
        "label": label,
        "description": _text(raw.get("description", ""), f"{where}.description"),
        "order": int(order_value) if order_value.is_integer() else order_value,
        "command_template": template,
        "fixed_args": fixed_args,
        "params": params,
    }


def validate_help_document(data: Any, manifest: dict | None = None) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise HelpFileError("help must be a JSON object")
    manifest = manifest or {}
    schema = data.get("schema", HELP_SCHEMA_VERSION)
    try:
        schema = int(schema)
    except (TypeError, ValueError) as exc:
        raise HelpFileError("schema must be an integer") from exc
    if schema != HELP_SCHEMA_VERSION:
        raise HelpFileError(f"unsupported help schema: {schema}")
    summary = _text(data.get("summary"), "summary")
    if not summary:
        display_name = str(manifest.get("name") or "插件")
        description = str(manifest.get("description") or "").strip()
        summary = f"{display_name}：{description}" if description else display_name
    usage = _text(data.get("usage"), "usage")
    if not usage:
        commands = [str(item) for item in (manifest.get("commands") or []) if item]
        usage = f"{commands[0]} [参数]" if commands else ""
    if not usage:
        raise HelpFileError("usage is required")
    raw_args = data.get("args") or []
    if not isinstance(raw_args, list):
        raise HelpFileError("args must be a list")
    args: list[dict[str, Any]] = []
    args_by_name: dict[str, dict[str, Any]] = {}
    for index, item in enumerate(raw_args):
        arg = _normalize_arg(item, index)
        if arg["name"] in args_by_name:
            raise HelpFileError(f"args contains duplicate name: {arg['name']}")
        args.append(arg)
        args_by_name[arg["name"]] = arg
    raw_examples = data.get("examples") or []
    if not isinstance(raw_examples, list):
        raise HelpFileError("examples must be a list")
    examples = [str(item) for item in raw_examples if str(item).strip()]
    raw_quick = data.get("quick") or []
    if not isinstance(raw_quick, list):
        raise HelpFileError("quick must be a list")
    quick = [_normalize_quick(item, index, args_by_name) for index, item in enumerate(raw_quick)]
    return {
        "schema": HELP_SCHEMA_VERSION,
        "summary": summary,
        "usage": usage,
        "notes": _text(data.get("notes", ""), "notes"),
        "args": args,
        "examples": examples,
        "quick": quick,
    }


def _cache_put(path: Path, entry: dict[str, Any]) -> None:
    with _CACHE_LOCK:
        _CACHE[str(path)] = entry


def _cache_get(path: Path) -> dict[str, Any] | None:
    try:
        stat = path.stat()
    except OSError:
        with _CACHE_LOCK:
            _CACHE.pop(str(path), None)
        return None
    with _CACHE_LOCK:
        entry = _CACHE.get(str(path))
    if entry and entry.get("mtime_ns") == stat.st_mtime_ns and entry.get("size") == stat.st_size:
        return entry
    return None


def invalidate_sidecar(plugin_path: Path | str) -> None:
    path = sidecar_path(plugin_path)
    with _CACHE_LOCK:
        _CACHE.pop(str(path), None)


def load_help_file(plugin_path: Path | str, manifest: dict | None = None) -> dict[str, Any] | None:
    path = sidecar_path(plugin_path)
    cached = _cache_get(path)
    if cached is not None:
        if cached.get("valid"):
            return cached
        return cached
    try:
        stat = path.stat()
    except OSError:
        return None
    raw = ""
    document = None
    error = ""
    valid = False
    try:
        if stat.st_size > MAX_HELP_BYTES:
            raise HelpFileError(f"help file exceeds {MAX_HELP_BYTES} bytes")
        raw = path.read_text(encoding="utf-8")
        parsed = json.loads(raw)
        document = validate_help_document(parsed, manifest)
        valid = True
    except Exception as exc:
        error = str(exc)
        if not raw:
            try:
                if stat.st_size <= MAX_HELP_BYTES:
                    raw = path.read_text(encoding="utf-8")
            except Exception:
                raw = ""
    entry = {
        "exists": True,
        "path": str(path),
        "raw": raw,
        "valid": valid,
        "document": document,
        "error": error,
        "mtime_ns": stat.st_mtime_ns,
        "size": stat.st_size,
    }
    _cache_put(path, entry)
    return entry


def save_help_file(plugin_path: Path | str, help_payload: Any, manifest: dict | None = None) -> dict[str, Any]:
    if isinstance(help_payload, str):
        try:
            parsed = json.loads(help_payload)
        except Exception as exc:
            raise HelpFileError(f"invalid help JSON: {exc}") from exc
    else:
        parsed = help_payload
    document = validate_help_document(parsed, manifest)
    serialized = json.dumps(document, ensure_ascii=False, indent=2) + "\n"
    encoded = serialized.encode("utf-8")
    if len(encoded) > MAX_HELP_BYTES:
        raise HelpFileError(f"help file exceeds {MAX_HELP_BYTES} bytes")
    path = sidecar_path(plugin_path)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(encoded)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)
    invalidate_sidecar(plugin_path)
    entry = load_help_file(plugin_path, manifest)
    if not entry or not entry.get("valid"):
        raise HelpFileError((entry or {}).get("error") or "help validation failed")
    return entry


def delete_help_file(plugin_path: Path | str) -> bool:
    path = sidecar_path(plugin_path)
    removed = False
    try:
        path.unlink()
        removed = True
    except FileNotFoundError:
        removed = False
    invalidate_sidecar(plugin_path)
    return removed
