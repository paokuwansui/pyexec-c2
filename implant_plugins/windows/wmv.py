import os
import shutil

PLUGIN = {"name": "Windows Move or Rename", "commands": ["wmv"], "platform": "windows", "risk": "R2", "description": "Python move/rename", "write_disk": True}


def run(runtime, args):
    source = os.path.abspath(os.path.expanduser(str(args.get("source", ""))))
    target = os.path.abspath(os.path.expanduser(str(args.get("target", ""))))
    shutil.move(source, target)
    runtime.emit(f"moved {source} -> {target}")
    return {"source": source, "target": target}
