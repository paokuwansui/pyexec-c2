import os
import shutil

PLUGIN = {"name": "Windows 复制文件或目录", "commands": ["wcp"], "platform": "windows", "risk": "R2", "description": "Python file/directory copy", "write_disk": True}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def run(runtime, args):
    source = _win_path(args.get("source", ""))
    target = _win_path(args.get("target", ""))
    if os.path.isdir(source):
        shutil.copytree(source, target, dirs_exist_ok=bool(args.get("overwrite", False)))
    else:
        shutil.copy2(source, target)
    runtime.emit(f"copied {source} -> {target}")
    return {"source": source, "target": target}
