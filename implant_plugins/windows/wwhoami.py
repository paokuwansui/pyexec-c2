import getpass
import os

PLUGIN = {"name": "Windows Current User", "commands": ["wwhoami"], "platform": "windows", "risk": "R0", "description": "Python implementation of whoami", "write_disk": False}


def run(runtime, args):
    data = {"user": getpass.getuser(), "username_env": os.environ.get("USERNAME", ""), "domain": os.environ.get("USERDOMAIN", "")}
    runtime.emit(data["user"])
    return data
