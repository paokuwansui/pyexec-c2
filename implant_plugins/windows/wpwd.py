import os

PLUGIN = {"name": "Windows Current Directory", "commands": ["wpwd"], "platform": "windows", "risk": "R0", "description": "Python implementation of current directory", "write_disk": False}


def run(runtime, args):
    value = os.getcwd()
    runtime.emit(value)
    return {"cwd": value}
