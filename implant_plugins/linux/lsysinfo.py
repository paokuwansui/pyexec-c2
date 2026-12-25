import getpass
import json
import os
import platform
import socket
import sys

PLUGIN = {
    "name": "Linux 系统信息",
    "commands": ["lsysinfo"],
    "platform": "linux",
    "risk": "R0",
    "description": "Python implementation of uname / system information",
    "write_disk": False,
}


def run(runtime, args):
    uname = os.uname()
    data = {
        "hostname": socket.gethostname(),
        "sysname": getattr(uname, "sysname", uname[0]),
        "release": getattr(uname, "release", uname[2]),
        "version": getattr(uname, "version", uname[3]),
        "machine": getattr(uname, "machine", uname[4]),
        "platform": platform.platform(),
        "python": sys.version,
        "user": getpass.getuser(),
        "cwd": os.getcwd(),
        "pid": os.getpid(),
    }
    runtime.emit(json.dumps(data, ensure_ascii=False, indent=2))
    return data
