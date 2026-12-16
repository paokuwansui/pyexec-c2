import json
import os

PLUGIN = {"name": "Windows Environment Variables", "commands": ["wenv"], "platform": "windows", "risk": "R1", "description": "Python implementation of env", "write_disk": False}


def run(runtime, args):
    data = dict(sorted(os.environ.items()))
    runtime.emit(json.dumps(data, ensure_ascii=False, indent=2))
    return {"environment": data}
