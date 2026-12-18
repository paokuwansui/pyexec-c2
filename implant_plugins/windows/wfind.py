import fnmatch
import os

PLUGIN = {"name": "Windows 文件查找", "commands": ["wfind"], "platform": "windows", "risk": "R1", "description": "Python implementation of Windows file search", "write_disk": False}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def run(runtime, args):
    root = _win_path(args.get("path") or ".")
    pattern = args.get("pattern") or "*"
    limit = int(args.get("limit", 2000))
    rows = []
    for base, dirs, files in os.walk(root):
        for name in dirs + files:
            if fnmatch.fnmatch(name.lower(), pattern.lower()):
                rows.append(os.path.join(base, name))
                if len(rows) >= limit:
                    break
        if len(rows) >= limit:
            break
    runtime.emit("\n".join(rows))
    return {"root": root, "pattern": pattern, "paths": rows, "truncated": len(rows) >= limit}
