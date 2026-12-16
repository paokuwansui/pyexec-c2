import getpass
import os

PLUGIN = {"name": "Windows User Context", "commands": ["wusers"], "platform": "windows", "risk": "R1", "description": "Windows User and Domain Context (no external commands)", "write_disk": False}


def run(runtime, args):
    data = {
        "user": getpass.getuser(),
        "username": os.environ.get("USERNAME", ""),
        "userdomain": os.environ.get("USERDOMAIN", ""),
        "userprofile": os.environ.get("USERPROFILE", ""),
        "computername": os.environ.get("COMPUTERNAME", ""),
    }
    runtime.emit("\n".join(f"{key}: {value}" for key, value in data.items()))
    return data
