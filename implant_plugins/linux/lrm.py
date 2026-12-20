import os
import shutil

PLUGIN = {"name": "Linux 删除文件或目录", "commands": ["lrm"], "platform": "linux", "risk": "R3", "description": "Python file/directory removal", "write_disk": True}


def _parse_bool(value, default=False):
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "y", "on"}:
        return True
    if text in {"0", "false", "no", "n", "off", ""}:
        return False
    raise ValueError("recursive must be a boolean")


def run(runtime, args):
    raw_path = str(args.get("path", "") or "").strip()
    if not raw_path:
        return {"path": "", "removed": False, "error": "path is required"}
    try:
        recursive = _parse_bool(args.get("recursive", False))
    except ValueError as exc:
        return {"path": raw_path, "removed": False, "error": str(exc)}
    path = os.path.abspath(os.path.expanduser(raw_path))
    real_path = os.path.realpath(path)
    dangerous = {
        os.path.realpath("/"),
        os.path.realpath(os.path.expanduser("~")),
        os.path.realpath(os.getcwd()),
    }
    if real_path in dangerous:
        return {"path": path, "removed": False, "error": "refusing to remove root, home, or current working directory"}
    if not os.path.exists(path):
        return {"path": path, "removed": False, "error": "path not found"}
    if os.path.isdir(path) and not os.path.islink(path):
        if not recursive:
            os.rmdir(path)
        else:
            shutil.rmtree(path)
    else:
        os.remove(path)
    if os.path.exists(path):
        return {"path": path, "removed": False, "error": "path still exists"}
    runtime.emit(f"removed {path}")
    return {"path": path, "removed": True}
