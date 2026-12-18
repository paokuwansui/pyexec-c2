import os

PLUGIN = {"name": "Windows 创建目录", "commands": ["wmkdir"], "platform": "windows", "risk": "R2", "description": "Python recursive directory creation", "write_disk": True}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def run(runtime, args):
    path = _win_path(args.get("path", ""))
    existed = os.path.exists(path)
    os.makedirs(path, exist_ok=bool(args.get("exist_ok", True)))
    runtime.emit(path)
    return {"path": path, "created": not existed}
