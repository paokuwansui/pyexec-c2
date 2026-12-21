import os
import signal
import subprocess

PLUGIN = {"name": "Linux Bash 执行", "commands": ["lexec"], "platform": "linux", "risk": "R3", "description": "Explicitly execute commands via /bin/bash -lc (high-risk capability)", "write_disk": False}


def run(runtime, args):
    command = str(args.get("command", ""))
    if not command:
        return {"error": "command is required"}
    timeout = args.get("timeout")
    if timeout in (None, ""):
        timeout = None
    else:
        timeout = float(timeout)
        if timeout < 0:
            return {"error": "timeout must be >= 0"}
        if timeout == 0:
            timeout = None
    proc = subprocess.Popen(["/bin/bash", "-lc", command], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, start_new_session=True)
    runtime.track_process(proc)
    timed_out = False
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        stdout, stderr = proc.communicate()
    finally:
        runtime.untrack_process(proc)
    output = stdout + stderr
    runtime.emit(output)
    return {"command": command, "returncode": proc.returncode, "stdout": stdout, "stderr": stderr, "timed_out": timed_out}
