import os
import shutil

PLUGIN = {"name": "Windows 移动或重命名", "commands": ["wmv"], "platform": "windows", "risk": "R2", "description": "Python move/rename", "write_disk": True}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def run(runtime, args):
    source = _win_path(args.get("source", ""))
    target = _win_path(args.get("target", ""))
    shutil.move(source, target)
    runtime.emit(f"moved {source} -> {target}")
    return {"source": source, "target": target}
