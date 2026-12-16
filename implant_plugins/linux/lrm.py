import os
import shutil

PLUGIN = {"name": "Linux Remove File or Directory", "commands": ["lrm"], "platform": "linux", "risk": "R3", "description": "Python file/directory removal", "write_disk": True}


def run(runtime, args):
    path = os.path.abspath(os.path.expanduser(str(args.get("path", ""))))
    recursive = bool(args.get("recursive", False))
    if os.path.isdir(path):
        if not recursive:
            os.rmdir(path)
        else:
            shutil.rmtree(path)
    elif os.path.exists(path):
        os.remove(path)
    if not os.path.exists(path):
        return {"path": path, "removed": False, "error": "path not found"}
    runtime.emit(f"removed {path}")
    return {"path": path, "removed": True}
