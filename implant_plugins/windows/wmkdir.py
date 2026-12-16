import os

PLUGIN = {"name": "Windows Make Directory", "commands": ["wmkdir"], "platform": "windows", "risk": "R2", "description": "Python recursive directory creation", "write_disk": True}


def run(runtime, args):
    path = os.path.abspath(os.path.expanduser(str(args.get("path", ""))))
    existed = os.path.exists(path)
    os.makedirs(path, exist_ok=bool(args.get("exist_ok", True)))
    runtime.emit(path)
    return {"path": path, "created": not existed}
