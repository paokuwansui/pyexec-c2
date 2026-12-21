import os
import sys

PLUGIN = {
    "name": "Windows 进程隐藏/伪装",
    "commands": ["wprocesshide"],
    "platform": "windows",
    "risk": "R2",
    "description": "Change the console window title and Python argv[0] to reduce process title exposure",
    "write_disk": False,
}


def _clean_name(value):
    text = str(value or "").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"', "`"):
        text = text[1:-1].strip()
    return text


def _load_ctypes():
    try:
        import ctypes
        if not hasattr(ctypes, "CDLL") or not hasattr(ctypes, "windll"):
            return None
        return ctypes
    except Exception:
        return None


def run(runtime, args):
    if os.name != "nt":
        return {"ok": False, "error": "wprocesshide is Windows-only"}
    requested = _clean_name((args or {}).get("new_name") or (args or {}).get("name") or "")
    name = requested or "svchost.exe"
    methods = []
    error = ""
    try:
        ctypes = _load_ctypes()
        if ctypes is None:
            try:
                sys.argv[0] = name
                methods.append("python_argv0")
            except Exception:
                pass
            result = {"ok": False, "requested": name, "applied": name, "methods": methods, "error": "Windows identity APIs unavailable: ctypes.CDLL/windll missing"}
            runtime.emit(f"Windows process identity limited: {name}")
            return result
        kernel32 = ctypes.windll.kernel32
        user32 = ctypes.windll.user32
        from ctypes import wintypes
        kernel32.GetConsoleWindow.restype = wintypes.HWND
        kernel32.SetConsoleTitleW.argtypes = [wintypes.LPCWSTR]
        user32.SetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPCWSTR]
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
