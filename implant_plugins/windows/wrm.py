import os
import shutil

PLUGIN = {"name": "Windows 删除文件或目录", "commands": ["wrm"], "platform": "windows", "risk": "R3", "description": "Python file/directory removal", "write_disk": True}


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


def _win_path(value):
    text = str(value or "").strip()
    if not text:
        raise ValueError("path is required")
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def run(runtime, args):
    try:
        path = _win_path(args.get("path", ""))
        recursive = _parse_bool(args.get("recursive", False))
    except ValueError as exc:
        return {"path": str(args.get("path", "") or ""), "removed": False, "error": str(exc)}
    real_path = os.path.realpath(path)
    drive, _ = os.path.splitdrive(real_path)
    dangerous = {
        os.path.realpath(drive + os.sep) if drive else os.path.realpath(os.sep),
        os.path.realpath(os.path.expanduser("~")),
        os.path.realpath(os.getcwd()),
    }
    if real_path in dangerous:
        return {"path": path, "removed": False, "error": "refusing to remove drive root, home, or current working directory"}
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
