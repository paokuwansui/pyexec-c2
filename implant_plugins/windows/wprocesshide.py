import ctypes
import os
import sys

PLUGIN = {
    "name": "Windows Process Hide / Masquerade",
    "commands": ["wprocesshide"],
    "platform": "windows",
    "risk": "R2",
    "description": "Change the console window title and Python argv[0] to reduce process title exposure",
    "write_disk": False,
}


def run(runtime, args):
    if os.name != "nt":
        return {"ok": False, "error": "wprocesshide is Windows-only"}
    requested = str((args or {}).get("new_name") or (args or {}).get("name") or "").strip()
    name = requested or "svchost.exe"
    methods = []
    error = ""
    try:
        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32
        if kernel32.SetConsoleTitleW(name):
            methods.append("SetConsoleTitleW")
        hwnd = kernel32.GetConsoleWindow()
        if hwnd:
            user32.SetWindowTextW(hwnd, name)
            methods.append("SetWindowTextW")
        try:
            sys.argv[0] = name
            methods.append("python_argv0")
        except Exception:
            pass
        result = {"ok": bool(methods), "requested": name, "applied": name, "methods": methods}
        if not methods:
            result["error"] = "no Windows identity API accepted the change"
        runtime.emit(f"Windows process identity applied: {name}")
        return result
    except Exception as exc:
        error = str(exc)
    runtime.emit(f"Windows process identity failed: {error}")
    return {"ok": False, "error": error, "requested": name}
