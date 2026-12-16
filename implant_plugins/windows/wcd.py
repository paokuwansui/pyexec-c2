import os

PLUGIN = {
    "name": "Windows cd",
    "commands": ["wcd"],
    "platform": "windows",
    "risk": "R0",
    "description": "Change current working directory via Python os.chdir",
    "write_disk": False,
}


def run(runtime, args):
    target = str(args.get("path", "")).strip()
    if not target:
        return {"error": "path is required"}
    target = os.path.abspath(os.path.expanduser(target))
    previous = os.getcwd()
    os.chdir(target)
    current = os.getcwd()
    runtime.emit(current)
    return {"previous": previous, "cwd": current}
