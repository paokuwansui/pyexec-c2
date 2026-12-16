import os
import pwd
import time

PLUGIN = {
    "name": "Linux Process List",
    "commands": ["lps"],
    "platform": "linux",
    "risk": "R0",
    "description": "ps -ef style process list with parent/child tree structure",
    "write_disk": False,
}


def _read_status(pid):
    status = {}
    try:
        with open(f"/proc/{pid}/status", "r") as fh:
            for line in fh:
                if ":" in line:
                    key, value = line.split(":", 1)
                    status[key.strip()] = value.strip()
    except OSError:
        pass
    return status


def _read_stat(pid):
    try:
        with open(f"/proc/{pid}/stat", "r") as fh:
            raw = fh.read()
        close = raw.rfind(")")
        left = raw[:close + 1]
        comm = left[left.find("(") + 1:close]
        fields = raw[close + 2:].split()
        # fields starts at /proc/<pid>/stat field 3 (state)
        return {
            "comm": comm,
            "ppid": int(fields[1]),
            "tty_nr": int(fields[4]),
            "utime": int(fields[11]),
            "stime": int(fields[12]),
            "starttime": int(fields[19]),
        }
    except (OSError, ValueError, IndexError):
        return {}


def _cmdline(pid, comm):
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            raw = fh.read().replace(b"\x00", b" ").strip()
        text = raw.decode("utf-8", "replace").strip()
        return text or f"[{comm}]"
    except OSError:
        return f"[{comm}]"


def _tty(pid):
    try:
        target = os.readlink(f"/proc/{pid}/fd/0")
        if target.startswith("/dev/"):
            return target[5:]
    except OSError:
        pass
    return "?"


def _format_cpu_time(total_ticks, hz):
    seconds = max(0, int(total_ticks / hz))
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def run(runtime, args):
    try:
        hz = os.sysconf("SC_CLK_TCK")
    except (ValueError, OSError):
        hz = 100
    try:
        with open("/proc/uptime", "r") as fh:
            uptime = float(fh.read().split()[0])
    except (OSError, ValueError):
        uptime = 0.0
    boot_time = time.time() - uptime
    now = time.time()
    rows = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        stat = _read_stat(pid)
        if not stat:
            continue
        status = _read_status(pid)
        uid_raw = (status.get("Uid", "").split() or [""])[0]
        try:
            uid = int(uid_raw)
            user = pwd.getpwuid(uid).pw_name
        except (ValueError, KeyError):
            user = uid_raw or "?"
        total_ticks = int(stat.get("utime", 0)) + int(stat.get("stime", 0))
        started = boot_time + (int(stat.get("starttime", 0)) / hz)
        elapsed = max(1.0, now - started)
        cpu_percent = min(99, int(round(((total_ticks / hz) / elapsed) * 100)))
        if time.strftime("%Y-%m-%d", time.localtime(started)) == time.strftime("%Y-%m-%d", time.localtime(now)):
            stime = time.strftime("%H:%M", time.localtime(started))
        else:
            stime = time.strftime("%b%d", time.localtime(started))
        rows.append({
            "uid": user,
            "pid": pid,
            "ppid": int(stat.get("ppid", 0)),
            "c": cpu_percent,
            "stime": stime,
            "tty": _tty(pid),
            "time": _format_cpu_time(total_ticks, hz),
            "cmd": _cmdline(pid, stat.get("comm", "")),
            "name": stat.get("comm", ""),
            "state": status.get("State", ""),
        })

    by_pid = {row["pid"]: row for row in rows}
    children = {}
    for row in rows:
        children.setdefault(row["ppid"], []).append(row["pid"])
    for child_list in children.values():
        child_list.sort()
    roots = sorted(pid for pid in by_pid if by_pid[pid]["ppid"] not in by_pid)
    ordered = []
    visited = set()

    def walk(pid, prefix, is_last, is_root):
        if pid in visited or pid not in by_pid:
            return
        visited.add(pid)
        row = by_pid[pid]
        if is_root:
            tree = ""
        else:
            tree = prefix + ("└─ " if is_last else "├─ ")
        ordered.append((row, tree))
        child_prefix = prefix + ("   " if is_last else "│  ") if not is_root else ""
        child_pids = [item for item in children.get(pid, []) if item not in visited]
        for index, child in enumerate(child_pids):
            walk(child, child_prefix, index == len(child_pids) - 1, False)

    for index, root in enumerate(roots):
        walk(root, "", index == len(roots) - 1, True)
    # Keep orphaned/cyclic entries visible rather than silently dropping them.
    for pid in sorted(by_pid):
        if pid not in visited:
            walk(pid, "", True, True)

    lines = ["UID          PID    PPID  C STIME TTY          TIME CMD"]
    for row, tree in ordered:
        lines.append(
            f"{row['uid']:<10} {row['pid']:>7} {row['ppid']:>7} {row['c']:>3} "
            f"{row['stime']:<5} {row['tty']:<8} {row['time']:>8} {tree}{row['cmd']}"
        )
    runtime.emit("\n".join(lines))
    return {"processes": [row for row, _ in ordered]}
