import os

PLUGIN = {
    "name": "Windows 切换目录",
    "commands": ["wcd"],
    "platform": "windows",
    "risk": "R0",
    "description": "Change current working directory via Python os.chdir",
    "write_disk": False,
}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def run(runtime, args):
    target = str(args.get("path", "")).strip()
    if not target:
        return {"error": "path is required"}
    target = _win_path(target)
    previous = os.getcwd()
    os.chdir(target)
    current = os.getcwd()
    runtime.emit(current)
    return {"previous": previous, "cwd": current}
