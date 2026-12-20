import getpass
import glob
import os
import platform
import re
import shlex
import shutil
import socket
import subprocess

PLUGIN = {
    "name": "Windows 直接执行",
    "commands": ["wexec"],
    "platform": "windows",
    "risk": "R3",
    "description": "Execute Windows commands in-process for common builtins or directly via CreateProcess without cmd/PowerShell unless shell=cmd/powershell is explicitly requested",
    "write_disk": False,
}

BUILTINS = {
    "cd", "chdir", "pwd", "echo", "set", "dir", "type", "copy", "move",
    "del", "erase", "mkdir", "md", "rmdir", "rd", "ver", "whoami", "hostname", "where",
}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def _tokens(command):
    parts = shlex.split(command, posix=False)
    cleaned = []
    for part in parts:
        if len(part) >= 2 and part[0] in "\"'" and part[-1] == part[0]:
            part = part[1:-1]
        cleaned.append(part)
    return cleaned


def _expand_env(text):
    return re.sub(r"%([^%]+)%", lambda match: os.environ.get(match.group(1), match.group(0)), text)


def _has_shell_syntax(command):
    quote = None
    for ch in command:
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "|&<>":
            return True
    return False


def _format_dir(path, bare):
    items = []
    with os.scandir(path) as entries:
        for entry in entries:
            try:
                info = entry.stat(follow_symlinks=False)
                items.append((entry.is_dir(follow_symlinks=False), entry.name, info.st_size, info.st_mtime))
            except OSError:
                items.append((False, entry.name, 0, 0))
    items.sort(key=lambda item: (not item[0], item[1].lower()))
    if bare:
        return "".join(item[1] + "\n" for item in items)
    lines = [f"Directory: {path}"]
    for is_dir, name, size, _ in items:
        suffix = "<DIR>" if is_dir else str(size)
        lines.append(f"{suffix:>12}  {name}")
    return "\n".join(lines) + "\n"


def _builtin(name, command, args):
    if name in {"cd", "chdir"}:
        values = [item for item in args if item.lower() not in {"/d"}]
        if not values:
            return 0, os.getcwd() + "\n", ""
        os.chdir(_win_path(values[0]))
        return 0, os.getcwd() + "\n", ""
    if name == "pwd":
        return 0, os.getcwd() + "\n", ""
    if name == "echo":
        text = _expand_env(" ".join(args))
        if text.strip().lower() in {"off", "on"}:
            return 0, "", ""
        return 0, text + "\n", ""
    if name == "set":
        if not args:
            return 0, "".join(f"{key}={value}\n" for key, value in sorted(os.environ.items())), ""
        assignment = " ".join(args)
        if "=" in assignment:
            key, value = assignment.split("=", 1)
            if key:
                os.environ[key] = value
            return 0, "", ""
        value = os.environ.get(assignment)
        if value is None:
            return 1, "", f"Environment variable {assignment} not defined\n"
        return 0, f"{assignment}={value}\n", ""
    if name == "type":
        if not args:
            return 1, "", "type: path is required\n"
        output = []
        for raw in args:
            path = _win_path(raw)
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                output.append(handle.read())
        return 0, "".join(output), ""
    if name == "dir":
        flags = [item.lower() for item in args if item.startswith("/") or item.startswith("-")]
        paths = [item for item in args if not item.startswith("/") and not item.startswith("-")]
        path = _win_path(paths[0] if paths else ".")
        return 0, _format_dir(path, "/b" in flags), ""
    if name == "copy":
        paths = [item for item in args if not item.startswith("/")]
        if len(paths) < 2:
            return 1, "", "copy: source and destination are required\n"
        sources = glob.glob(_win_path(paths[0])) if any(ch in paths[0] for ch in "*?") else [_win_path(paths[0])]
        destination = _win_path(paths[1])
        for source in sources:
            target = os.path.join(destination, os.path.basename(source)) if os.path.isdir(destination) else destination
            shutil.copy2(source, target)
        return 0, f"copied {len(sources)} file(s)\n", ""
    if name == "move":
        paths = [item for item in args if not item.startswith("/")]
        if len(paths) < 2:
            return 1, "", "move: source and destination are required\n"
        shutil.move(_win_path(paths[0]), _win_path(paths[1]))
        return 0, "moved\n", ""
    if name in {"del", "erase"}:
        paths = [item for item in args if not item.startswith("/")]
        if not paths:
            return 1, "", "del: path is required\n"
        removed = 0
        for raw in paths:
            pattern = _win_path(raw) if any(ch in raw for ch in "*?") else _win_path(raw)
            matches = glob.glob(pattern) if any(ch in raw for ch in "*?") else [pattern]
            for match in matches:
                if os.path.isfile(match):
                    os.remove(match)
                    removed += 1
        return 0, f"deleted {removed} file(s)\n", ""
    if name in {"mkdir", "md"}:
        paths = [item for item in args if not item.startswith("/")]
        if not paths:
            return 1, "", "mkdir: path is required\n"
        for raw in paths:
            os.makedirs(_win_path(raw), exist_ok=True)
        return 0, "", ""
    if name in {"rmdir", "rd"}:
        flags = {item.lower() for item in args if item.startswith("/")}
        paths = [item for item in args if not item.startswith("/")]
        if not paths:
            return 1, "", "rmdir: path is required\n"
        for raw in paths:
            path = _win_path(raw)
            if "/s" in flags:
                shutil.rmtree(path)
            else:
                os.rmdir(path)
        return 0, "", ""
    if name == "ver":
        return 0, platform.platform() + "\n", ""
    if name == "whoami":
        domain = os.environ.get("USERDOMAIN", "")
        user = os.environ.get("USERNAME") or getpass.getuser()
        return 0, (f"{domain}\\{user}" if domain else user) + "\n", ""
    if name == "hostname":
        return 0, socket.gethostname() + "\n", ""
    if name == "where":
        if not args:
            return 1, "", "where: pattern is required\n"
        found = []
        for pattern in args:
            match = shutil.which(pattern)
            if match:
                found.append(match)
        if not found:
            return 1, "", "INFO: Could not find files for the given pattern(s).\n"
        return 0, "".join(item + "\n" for item in found), ""
    return None


def _timeout(args):
    raw = args.get("timeout")
    if raw is None or raw == "":
        return None
    value = float(raw)
    if value <= 0:
        raise ValueError("timeout must be positive")
    return min(value, 3600.0)


def _run_process(target, shell_mode):
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        args=target,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=flags,
    )
    return proc


def run(runtime, args):
    command = str(args.get("command", ""))
    if not command.strip():
        return {"error": "command is required"}
    try:
        timeout = _timeout(args)
    except (TypeError, ValueError) as exc:
        return {"error": f"invalid timeout: {exc}"}
    requested = str(args.get("shell") or "direct").strip().lower()
    if requested in {"true", "1", "yes", "cmd", "cmd.exe"}:
        shell_mode = "cmd"
        target = ["cmd.exe", "/d", "/s", "/c", command]
    elif requested in {"powershell", "powershell.exe", "ps", "pwsh", "pwsh.exe"}:
        shell_mode = "powershell"
        target = ["pwsh.exe" if "pwsh" in requested else "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command]
    elif requested in {"direct", "auto", "none", "false", "0", "inprocess", "internal", ""}:
        shell_mode = "direct"
        if _has_shell_syntax(command):
            return {
                "command": command,
                "shell": "direct",
                "returncode": 2,
                "error": "shell operators (|, &, <, >) require shell=cmd or shell=powershell",
                "stdout": "",
                "stderr": "",
                "in_process": False,
            }
        tokens = _tokens(command)
        if not tokens:
            return {"error": "command is required"}
        first = tokens[0].lower()
        builtin_name = first[:-4] if first.endswith(".exe") else first
        if builtin_name in BUILTINS:
            try:
                result = _builtin(builtin_name, command, tokens[1:])
            except Exception as exc:
                return {
                    "command": command,
                    "shell": "inprocess",
                    "returncode": 1,
                    "stdout": "",
                    "stderr": str(exc) + "\n",
                    "in_process": True,
                    "process_created": False,
                }
            if result is not None:
                returncode, stdout, stderr = result
                combined = (stdout or "") + (stderr or "")
                if combined:
                    runtime.emit(combined.rstrip("\n"))
                return {
                    "command": command,
                    "shell": "inprocess",
                    "returncode": returncode,
                    "stdout": stdout,
                    "stderr": stderr,
                    "in_process": True,
                    "process_created": False,
                    "timed_out": False,
                }
        target = command
    else:
        return {"error": "shell must be direct, cmd, or powershell"}

    try:
        proc = _run_process(target, shell_mode)
    except FileNotFoundError as exc:
        return {"command": command, "shell": shell_mode, "returncode": 127, "error": str(exc), "stdout": "", "stderr": ""}
    runtime.track_process(proc)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        except Exception:
            pass
        proc.kill()
        stdout, stderr = proc.communicate()
        timed_out = True
    finally:
        runtime.untrack_process(proc)
    output = (stdout or "") + (stderr or "")
    if output:
        runtime.emit(output.rstrip("\n"))
    return {
        "command": command,
        "shell": shell_mode,
        "returncode": proc.returncode,
        "stdout": stdout or "",
        "stderr": stderr or "",
        "in_process": False,
        "process_created": True,
        "shell_intermediate": shell_mode in {"cmd", "powershell"},
        "timed_out": timed_out,
    }
