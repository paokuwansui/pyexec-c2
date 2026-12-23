import shutil
import subprocess

PLUGIN = {
    "name": "Windows PowerShell 执行",
    "commands": ["powershell"],
    "platform": "windows",
    "risk": "R3",
    "description": "Execute commands through powershell.exe -Command; preserve backslashes, forward slashes and URLs verbatim",
    "write_disk": False,
}


def _timeout(args):
    raw = (args or {}).get("timeout")
    if raw in (None, ""):
        return None
    value = float(raw)
    if value < 0:
        raise ValueError("timeout must be >= 0")
    if value == 0:
        return None
    return min(value, 86400.0)


def _powershell_executable():
    for candidate in ("powershell.exe", "pwsh.exe"):
        try:
            found = shutil.which(candidate)
        except Exception:
            found = None
        if found:
            return found
    return "powershell.exe"


def _kill_tree(proc):
    try:
        exe = shutil.which("taskkill.exe") or "taskkill"
        subprocess.run([exe, "/F", "/T", "/PID", str(proc.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def run(runtime, args):
    command = str((args or {}).get("command", ""))
    if not command.strip():
        return {"error": "command is required"}
    try:
        timeout = _timeout(args or {})
    except (TypeError, ValueError) as exc:
        return {"error": "invalid timeout: " + str(exc)}
    executable = _powershell_executable()
    target = [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command]
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(
            args=target,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            errors="replace",
            creationflags=flags,
        )
    except FileNotFoundError:
        return {"command": command, "shell": "powershell", "executable": executable, "returncode": 127, "error": "program not found: " + executable, "stdout": "", "stderr": "", "timed_out": False}
    except Exception as exc:
        return {"command": command, "shell": "powershell", "executable": executable, "returncode": 127, "error": str(exc), "stdout": "", "stderr": "", "timed_out": False}
    runtime.track_process(proc)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(proc)
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except Exception:
            stdout, stderr = "", ""
    finally:
        runtime.untrack_process(proc)
    output = (stdout or "") + (stderr or "")
    if output:
        runtime.emit(output.rstrip("\n"))
    return {
        "command": command,
        "shell": "powershell",
        "executable": executable,
        "target": target,
        "returncode": proc.returncode,
        "stdout": stdout or "",
        "stderr": stderr or "",
        "timed_out": timed_out,
    }
