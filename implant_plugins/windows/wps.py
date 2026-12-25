import ctypes
import sys
from ctypes import wintypes

PLUGIN = {
    "name": "Windows 进程列表",
    "commands": ["wps"],
    "platform": "windows",
    "risk": "R0",
    "description": "tasklist-style Windows process list with session, memory usage and parent-child process tree",
    "write_disk": False,
}

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
try:
    wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
except Exception:
    wtsapi32 = None

TH32CS_SNAPPROCESS = 0x00000002
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
WTS_CURRENT_SERVER_HANDLE = 0
WTS_WIN_STATION_NAME = 6


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_size_t),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("PageFaultCount", wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _text(value):
    if value is None:
        return ""
    try:
        if isinstance(value, bytes):
            return value.decode("utf-8", "replace")
        if sys.version_info[0] < 3 and not isinstance(value, type(u"")):
            if isinstance(value, str):
                return value.decode("utf-8", "replace")
        return str(value)
    except Exception:
        try:
            return type(u"")(value)
        except Exception:
            return ""


def _comma(value):
    text = str(int(value))
    out = ""
    while len(text) > 3:
        out = "," + text[-3:] + out
        text = text[:-3]
    return text + out


def _session_name(session_id):
    if session_id == 0:
        return "Services"
    if wtsapi32 is not None:
        buf = wintypes.LPWSTR()
        size = wintypes.DWORD()
        try:
            if wtsapi32.WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                wintypes.DWORD(session_id),
                WTS_WIN_STATION_NAME,
                ctypes.byref(buf),
                ctypes.byref(size),
            ):
                value = _text(buf.value).strip()
                try:
                    wtsapi32.WTSFreeMemory(ctypes.cast(buf, ctypes.c_void_p))
                except Exception:
                    pass
                if value:
                    return value
        except Exception:
            pass
    return "Console"


def _process_details(pid):
    session_id = 0
    try:
        sid = wintypes.DWORD(0)
        if kernel32.ProcessIdToSessionId(wintypes.DWORD(pid), ctypes.byref(sid)):
            session_id = int(sid.value)
    except Exception:
        session_id = 0
    handle = 0
    for rights in (
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
        PROCESS_QUERY_LIMITED_INFORMATION,
    ):
        try:
            handle = kernel32.OpenProcess(rights, False, pid)
        except Exception:
            handle = 0
        if handle:
            break
    full_name = ""
    memory_k = None
    if handle:
        try:
            buff = ctypes.create_unicode_buffer(260)
            size = wintypes.DWORD(260)
            if kernel32.QueryFullProcessImageNameW(handle, 0, buff, ctypes.byref(size)):
                full_name = buff.value.replace("/", "\\").rsplit("\\", 1)[-1]
        except Exception:
            full_name = ""
        try:
            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(PROCESS_MEMORY_COUNTERS)
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                memory_k = int(counters.WorkingSetSize // 1024)
        except Exception:
            memory_k = None
        try:
            kernel32.CloseHandle(handle)
        except Exception:
            pass
    return full_name, session_id, _session_name(session_id), memory_k


def _ordered_tree(rows):
    by_pid = {}
    for row in rows:
        by_pid[row["pid"]] = row
    children = {}
    for row in rows:
        parent = row["ppid"]
        if parent in by_pid and parent != row["pid"]:
            children.setdefault(parent, []).append(row["pid"])
    for child_list in children.values():
        child_list.sort()
    roots = sorted(
        pid for pid, row in by_pid.items()
        if row["ppid"] not in by_pid or row["ppid"] == pid
    )
    ordered = []
    visited = set()

    def walk(pid, prefix, is_last, is_root):
        if pid in visited or pid not in by_pid:
            return
        visited.add(pid)
        row = by_pid[pid]
        if is_root:
            tree_name = row["name"]
            tree_prefix = ""
        else:
            branch = "\\-- " if is_last else "|-- "
            tree_prefix = prefix + branch
            tree_name = tree_prefix + row["name"]
        ordered.append((row, tree_name, tree_prefix))
        child_prefix = ""
        if not is_root:
            child_prefix = prefix + ("    " if is_last else "|   ")
        child_pids = [pid_item for pid_item in children.get(pid, []) if pid_item not in visited]
        for index, child in enumerate(child_pids):
            walk(child, child_prefix, index == len(child_pids) - 1, False)

    for root in roots:
        walk(root, "", True, True)
    for pid in sorted(by_pid):
        if pid not in visited:
            walk(pid, "", True, True)
    return ordered


def run(runtime, args):
    try:
        kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        kernel32.Process32FirstW.restype = wintypes.BOOL
        kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        kernel32.Process32NextW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
        ]
        kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
        kernel32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        kernel32.ProcessIdToSessionId.restype = wintypes.BOOL
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD,
        ]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        if wtsapi32 is not None:
            wtsapi32.WTSQuerySessionInformationW.argtypes = [
                wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
                ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.DWORD),
            ]
            wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL
            wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
            wtsapi32.WTSFreeMemory.restype = None
    except Exception as exc:
        return {"processes": [], "error": "WinAPI init failed: " + str(exc)}

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    invalid_handle = ctypes.c_void_p(-1).value
    if not snapshot or snapshot == invalid_handle:
        return {"processes": [], "error": "CreateToolhelp32Snapshot failed"}
    rows = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            pid = int(entry.th32ProcessID)
            ppid = int(entry.th32ParentProcessID)
            fallback_name = _text(entry.szExeFile).strip()
            full_name, session_id, session_name, memory_k = _process_details(pid)
            name = full_name or fallback_name or "[unknown]"
            rows.append({
                "pid": pid,
                "ppid": ppid,
                "name": name,
                "session_id": session_id,
                "session_name": session_name,
                "memory_k": memory_k,
            })
            entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        try:
            kernel32.CloseHandle(snapshot)
        except Exception:
            pass
    if not rows:
        return {"processes": []}
    ordered = _ordered_tree(rows)
    name_width = max(25, max(len(tree_name) for _, tree_name, _ in ordered))
    lines = ["%-*s %8s %-16s %10s %11s" % (
        name_width, "Image Name", "PID", "Session Name", "Session#", "Mem Usage",
    )]
    lines.append("%s %s %s %s %s" % (
        "=" * name_width, "=" * 8, "=" * 16, "=" * 10, "=" * 11,
    ))
    output_rows = []
    for row, tree_name, tree_prefix in ordered:
        mem_text = (_comma(row["memory_k"]) + " K") if row["memory_k"] is not None else "N/A"
        lines.append("%-*s %8d %-16s %10d %11s" % (
            name_width, tree_name, row["pid"], row["session_name"], row["session_id"], mem_text,
        ))
        item = dict(row)
        item["tree"] = tree_name
        item["tree_prefix"] = tree_prefix
        output_rows.append(item)
    runtime.emit("\n".join(lines))
    return {"processes": output_rows}
