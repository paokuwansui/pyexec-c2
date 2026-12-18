import os
import shutil

PLUGIN = {"name": "Linux 删除文件或目录", "commands": ["lrm"], "platform": "linux", "risk": "R3", "description": "Python file/directory removal", "write_disk": True}


def run(runtime, args):
    path = os.path.abspath(os.path.expanduser(str(args.get("path", ""))))
    recursive = bool(args.get("recursive", False))
    if not os.path.exists(path):
        return {"path": path, "removed": False, "error": "path not found"}
    if os.path.isdir(path):
        if not recursive:
            os.rmdir(path)
        else:
            shutil.rmtree(path)
    else:
        os.remove(path)
    if os.path.exists(path):
        return {"path": path, "removed": False, "error": "path still exists"}
    runtime.emit(f"removed {path}")
    return {"path": path, "removed": True}
