import os
import shutil

PLUGIN = {"name": "Windows 复制文件或目录", "commands": ["wcp"], "platform": "windows", "risk": "R2", "description": "Python file/directory copy", "write_disk": True}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def _copy_tree(source, target, overwrite):
    if not overwrite or not os.path.exists(target):
        shutil.copytree(source, target)
        return
    for root, dirs, files in os.walk(source):
        rel = os.path.relpath(root, source)
        dest_dir = target if rel == "." else os.path.join(target, rel)
        os.makedirs(dest_dir, exist_ok=True)
        for name in files:
            shutil.copy2(os.path.join(root, name), os.path.join(dest_dir, name))


def run(runtime, args):
    source = _win_path(args.get("source", ""))
    target = _win_path(args.get("target", ""))
    if os.path.isdir(source):
        _copy_tree(source, target, bool(args.get("overwrite", False)))
    else:
        shutil.copy2(source, target)
    runtime.emit(f"copied {source} -> {target}")
    return {"source": source, "target": target}
