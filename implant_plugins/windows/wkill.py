import ctypes
from ctypes import wintypes

PLUGIN = {"name": "Windows 终止进程", "commands": ["wkill"], "platform": "windows", "risk": "R3", "description": "Python WinAPI TerminateProcess", "write_disk": False}

PROCESS_TERMINATE = 0x0001


def run(runtime, args):
    pid = int(args.get("pid"))
    k32 = ctypes.windll.kernel32
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = k32.OpenProcess(PROCESS_TERMINATE, False, pid)
    if not handle:
        return {"pid": pid, "error": "OpenProcess failed"}
    try:
        ok = k32.TerminateProcess(handle, int(args.get("exit_code", 1)))
        if not ok:
            return {"pid": pid, "error": "TerminateProcess failed"}
        runtime.emit(f"terminated pid {pid}")
        return {"pid": pid, "terminated": True}
    finally:
        k32.CloseHandle(handle)
