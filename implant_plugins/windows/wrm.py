import os
import shutil

PLUGIN = {"name": "Windows 删除文件或目录", "commands": ["wrm"], "platform": "windows", "risk": "R3", "description": "Python file/directory removal", "write_disk": True}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def run(runtime, args):
    path = _win_path(args.get("path", ""))
    recursive = bool(args.get("recursive", False))
    if not os.path.exists(path):
        return {"path": path, "removed": False, "error": "path not found"}
    if os.path.isdir(path):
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
