import json
import os

PLUGIN = {"name": "Linux Environment Variables", "commands": ["lenv"], "platform": "linux", "risk": "R1", "description": "Python implementation of env", "write_disk": False}


def run(runtime, args):
    data = dict(sorted(os.environ.items()))
    runtime.emit(json.dumps(data, ensure_ascii=False, indent=2))
    return {"environment": data}
