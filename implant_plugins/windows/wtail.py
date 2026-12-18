import os
from collections import deque

PLUGIN = {"name": "Windows 读取文件尾部", "commands": ["wtail"], "platform": "windows", "risk": "R1", "description": "Python implementation of tail", "write_disk": False}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def run(runtime, args):
    path = _win_path(args.get("path", ""))
    lines = max(1, int(args.get("lines", 20)))
    with open(path, "r", encoding=args.get("encoding", "utf-8"), errors="replace") as fh:
        tail = list(deque(fh, maxlen=lines))
    text = "".join(tail)
    runtime.emit(text)
    return {"path": path, "lines": len(tail), "text": text}
