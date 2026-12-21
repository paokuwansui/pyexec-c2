"""Windows command execution with direct CreateProcess and optional cmd/PowerShell."""
import getpass
import glob
import ntpath
import os
import platform
import re
import shutil
import socket
import subprocess

PLUGIN = {
    "name": "Windows 直接执行",
    "commands": ["wexec"],
    "platform": "windows",
    "risk": "R3",
    "description": "Execute Windows commands in-process for common builtins or directly via CreateProcess without cmd/PowerShell unless shell=cmd/powershell (or --shell cmd|powershell) is explicitly requested",
    "write_disk": False,
}

BUILTINS = {
    "cd", "chdir", "pwd", "echo", "set", "dir", "type", "copy", "move",
    "del", "erase", "mkdir", "md", "rmdir", "rd", "ver", "whoami", "hostname", "where",
}


def _env_get(name):
    try:
        if name in os.environ:
            return os.environ[name]
    except Exception:
        pass
    upper = str(name or "").upper()
    try:
        for key, value in os.environ.items():
            if str(key).upper() == upper:
                return value
    except Exception:
        pass
    return None


def _expand_env(text):
    value = str(text or "")

    def replace_percent(match):
        found = _env_get(match.group(1))
        return found if found is not None else match.group(0)

    def replace_ps(match):
        found = _env_get(match.group(1))
        return found if found is not None else match.group(0)

    value = re.sub(r"%([^%]+)%", replace_percent, value)
    value = re.sub(r"\$env:([A-Za-z_][A-Za-z0-9_]*)", replace_ps, value, flags=re.I)
    return value


def _strip_quotes(value):
    text = str(value or "").strip()
    if len(text) >= 2 and text[0] in "\"'" and text[-1] == text[0]:
        return text[1:-1]
    return text


def _win_path(value):
    text = _expand_env(_strip_quotes(value))
    if not text:
        text = "."
    if text.upper() == "%CD%":
        text = os.getcwd()
    if text == "~" or text.startswith("~\\") or text.startswith("~/"):
        text = ntpath.expanduser(text.replace("/", "\\"))
    text = text.replace("/", "\\")
    return ntpath.abspath(text)


def _tokens(command):
    """Parse a Windows command line into argv tokens preserving backslashes."""
    text = str(command or "")
    tokens = []
    buf = []
    quote = None
    i = 0
    size = len(text)
    while i < size:
        ch = text[i]
        if quote:
            if ch == quote:
                quote = None
                i += 1
                continue
            if quote == '"' and ch == "\\":
                j = i
                while j < size and text[j] == "\\":
                    j += 1
                count = j - i
                if j < size and text[j] == '"':
                    buf.append("\\" * (count // 2))
                    if count % 2:
                        buf.append('"')
                        j += 1
                    else:
                        quote = None
                        j += 1
                    i = j
                    continue
                buf.append("\\" * count)
                i = j
                continue
            buf.append(ch)
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            continue
        if ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
            i += 1
            continue
        if ch == "\\":
            j = i
            while j < size and text[j] == "\\":
                j += 1
            count = j - i
            if j < size and text[j] == '"':
                buf.append("\\" * (count // 2))
                if count % 2:
                    buf.append('"')
                    j += 1
                else:
                    quote = '"'
                    j += 1
                i = j
                continue
            buf.append("\\" * count)
            i = j
            continue
        buf.append(ch)
        i += 1
    if buf:
        tokens.append("".join(buf))
    return tokens


def _has_shell_syntax(command):
    quote = None
    for ch in str(command or ""):
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
        elif ch in "|&<>":
            return True
    return False


def _looks_like_path(token):
    text = str(token or "")
    if not text:
        return False
    if re.match(r"^[A-Za-z]:[\\/]", text) or text.startswith("\\\\"):
        return True
    if text.startswith("~") or text.startswith("./") or text.startswith(".\\") or text.startswith("../") or text.startswith("..\\"):
        return True
    if "\\" in text or "/" in text:
        return True
    if "%" in text or text.lower().startswith("$env:"):
        return True
    return False


def _resolve_program(token):
    text = _expand_env(_strip_quotes(token))
    if not text:
        return text
    if _looks_like_path(text):
        candidate = _win_path(text)
    else:
        candidate = text
    try:
        found = shutil.which(candidate)
    except Exception:
        found = None
    return found or candidate


def _normalize_argument(token):
    text = _expand_env(str(token or ""))
    if not text:
        return text
    if text == "~" or text.startswith("~\\") or text.startswith("~/"):
        return _win_path(text)
    if re.match(r"^[A-Za-z]:[\\/]", text) or text.startswith("\\\\"):
        return text.replace("/", "\\")
    if text.startswith("/") or text.startswith("-"):
        return text
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", text):
        return text
    if "\\" in text or "/" in text:
        return text.replace("/", "\\")
    return text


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
    lines = ["Directory: " + path]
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
        value = _env_get(assignment)
        if value is None:
            return 1, "", "Environment variable " + assignment + " not defined\n"
        return 0, f"{assignment}={value}\n", ""
    if name == "type":
        if not args:
            return 1, "", "type: path is required\n"
        output = []
        for raw in args:
            path = _win_path(raw)
            with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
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
            pattern = _win_path(raw)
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
        domain = _env_get("USERDOMAIN") or ""
        user = _env_get("USERNAME") or getpass.getuser()
        return 0, (f"{domain}\\{user}" if domain else user) + "\n", ""
    if name == "hostname":
        return 0, socket.gethostname() + "\n", ""
    if name == "where":
        if not args:
            return 1, "", "where: pattern is required\n"
        found = []
        for pattern in args:
            match = shutil.which(_expand_env(_strip_quotes(pattern)))
            if match:
                found.append(match)
        if not found:
            return 1, "", "INFO: Could not find files for the given pattern(s).\n"
        return 0, "".join(item + "\n" for item in found), ""
    return None


def _extract_inline_options(command, args):
    text = str(command or "").strip()
    shell = str((args or {}).get("shell") or "").strip()
    timeout = (args or {}).get("timeout")
    pattern = re.compile(
        r"^(?:--?)(shell|timeout|mode|via)(?:=|\s+)(?:\"([^\"]*)\"|'([^']*)'|(\S+))\s*",
        re.I,
    )
    while True:
        match = pattern.match(text)
        if not match:
            break
        key = match.group(1).lower()
        value = match.group(2)
        if value is None:
            value = match.group(3)
        if value is None:
            value = match.group(4)
        value = str(value or "").strip()
        if key in {"shell", "mode", "via"}:
            if not shell:
                shell = value
        elif key == "timeout":
            if timeout is None or timeout == "":
                timeout = value
        text = text[match.end():].lstrip()
    return text, shell, timeout


def _parse_timeout(raw):
    if raw is None or raw == "":
        return None
    value = float(raw)
    if value < 0:
        raise ValueError("timeout must be >= 0")
    if value == 0:
        return None
    return min(value, 86400.0)


def _shell_mode(value):
    requested = str(value or "").strip().lower().replace("_", "-")
    if requested in {"", "direct", "auto", "none", "false", "0", "inprocess", "internal"}:
        return "direct"
    if requested in {"true", "1", "yes", "cmd", "cmd.exe", "command"}:
        return "cmd"
    if requested in {"powershell", "powershell.exe", "ps", "pwsh", "pwsh.exe", "ps1"}:
        return "powershell"
    return ""


def _powershell_executable(preferred):
    text = str(preferred or "").lower()
    candidates = ["pwsh.exe", "powershell.exe"] if text.startswith("pwsh") else ["powershell.exe", "pwsh.exe"]
    for candidate in candidates:
        resolved = _resolve_program(candidate)
        try:
            if resolved and (os.path.isfile(resolved) or shutil.which(resolved)):
                return resolved
        except Exception:
            continue
    return candidates[0]


def _direct_target(command):
    tokens = _tokens(command)
    if not tokens:
        raise ValueError("command is required")
    program = _resolve_program(tokens[0])
    arguments = [_normalize_argument(item) for item in tokens[1:]]
    return [program] + arguments


def _run_process(target, shell_mode):
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.Popen(
        args=target,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        universal_newlines=True,
        errors="replace",
        creationflags=flags,
    )
    return proc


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
    raw_command = str((args or {}).get("command", ""))
    command, inline_shell, inline_timeout = _extract_inline_options(raw_command, args or {})
    if not command.strip():
        return {"error": "command is required"}
    try:
        timeout = _parse_timeout(inline_timeout)
    except (TypeError, ValueError) as exc:
        return {"error": f"invalid timeout: {exc}"}
    requested_raw = inline_shell or str((args or {}).get("shell") or "direct")
    shell_mode = _shell_mode(requested_raw)
    if not shell_mode:
        return {"error": "shell must be direct, cmd, or powershell"}

    executable = ""
    if shell_mode == "cmd":
        executable = _resolve_program("cmd.exe")
        # cmd.exe uses its own parser, not CommandLineToArgvW.  Passing a
        # pre-escaped argv list would turn quotes into backslash-quotes and
        # break paths containing spaces, so build one raw command line and
        # let /s strip the single outer quote pair.
        target = '"' + executable + '" /d /s /c "' + command + '"'
    elif shell_mode == "powershell":
        executable = _powershell_executable(requested_raw)
        target = [executable, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", command]
    else:
        if _has_shell_syntax(command):
            return {
                "command": command,
                "shell": "direct",
                "returncode": 2,
                "error": "shell operators (|, &, <, >) require --shell cmd or --shell powershell",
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
        try:
            target = _direct_target(command)
            executable = target[0]
        except Exception as exc:
            return {"command": command, "shell": "direct", "returncode": 2, "error": str(exc), "stdout": "", "stderr": "", "in_process": False}

    try:
        proc = _run_process(target, shell_mode)
    except FileNotFoundError:
        return {
            "command": command,
            "shell": shell_mode,
            "returncode": 127,
            "error": "program not found: " + str(executable or target[0]),
            "stdout": "",
            "stderr": "",
        }
    except Exception as exc:
        return {"command": command, "shell": shell_mode, "returncode": 127, "error": str(exc), "stdout": "", "stderr": ""}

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
        "shell": shell_mode,
        "executable": executable,
        "target": target,
        "returncode": proc.returncode,
        "stdout": stdout or "",
        "stderr": stderr or "",
        "in_process": False,
        "process_created": True,
        "shell_intermediate": shell_mode in {"cmd", "powershell"},
        "timed_out": timed_out,
    }
