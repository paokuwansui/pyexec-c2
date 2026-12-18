import os
import re

PLUGIN = {"name": "Windows 文本搜索", "commands": ["wgrep"], "platform": "windows", "risk": "R1", "description": "Python implementation of Windows recursive text search", "write_disk": False}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def run(runtime, args):
    path = _win_path(args.get("path") or ".")
    pattern = args.get("pattern") or ""
    flags = re.IGNORECASE if args.get("ignore_case") else 0
    regex = re.compile(pattern, flags)
    rows = []
    files = [path] if os.path.isfile(path) else [os.path.join(base, name) for base, _, names in os.walk(path) for name in names]
    for filename in files:
        try:
            with open(filename, "r", encoding="utf-8", errors="replace") as fh:
                for number, line in enumerate(fh, 1):
                    if regex.search(line):
                        rows.append({"path": filename, "line": number, "text": line.rstrip("\n")})
        except OSError:
            continue
    runtime.emit("\n".join(f"{r['path']}:{r['line']}:{r['text']}" for r in rows))
    return {"matches": rows}
