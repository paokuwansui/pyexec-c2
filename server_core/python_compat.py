"""Python compatibility profiles and source adapters for payload/task delivery.

The modern profile keeps source untouched.  Legacy Python 3 removes f-strings
and installs small standard-library shims.  The Python 2 profile additionally
rewrites a set of Python-3-only constructs and installs compatibility modules
before the delivered source is imported.
"""
from __future__ import annotations

import ast
import re
from typing import Any

PROFILES: dict[str, dict[str, Any]] = {
    "py3_modern": {
        "id": "py3_modern",
        "label": "最新 Python 3",
        "min_version": "3.6",
        "description": "当前最新 Python 3 模板，允许 f-string 和现代标准库。",
    },
    "py3_legacy": {
        "id": "py3_legacy",
        "label": "Python 3.4 兼容",
        "min_version": "3.4",
        "description": "移除 f-string，并注入 secrets / os.scandir / subprocess.run 等兼容层，适用于 Python 3.4。",
    },
    "py2": {
        "id": "py2",
        "label": "Python 2.7 兼容",
        "min_version": "2.7",
        "description": "移除 f-string 和 Python 3 专属语法，并注入 Python 2 兼容模块与函数。",
    },
}

LEGACY_PY3_PRELUDE = '''import sys as _compat_sys
import os as _compat_os
import binascii as _compat_binascii
import base64 as _compat_base64
import random as _compat_random
try:
    import secrets as _compat_secrets_mod
except Exception:
    class _CompatSecrets(object):
        @staticmethod
        def token_hex(n=32):
            return _compat_binascii.hexlify(_compat_os.urandom(int(n))).decode("ascii")
        @staticmethod
        def token_bytes(n=32):
            return _compat_os.urandom(int(n))
        @staticmethod
        def token_urlsafe(n=32):
            return _compat_base64.urlsafe_b64encode(_compat_os.urandom(int(n))).rstrip(b"=").decode("ascii")
        @staticmethod
        def randbelow(n):
            n = int(n)
            if n <= 0:
                raise ValueError("n must be positive")
            return _compat_random.SystemRandom().randrange(n)
    _compat_sys.modules.setdefault("secrets", _CompatSecrets)
if not hasattr(_compat_os, "scandir"):
    class _CompatDirEntry(object):
        def __init__(self, path, name):
            self.path = _compat_os.path.join(path, name)
            self.name = name
        def is_dir(self, follow_symlinks=True):
            return _compat_os.path.isdir(self.path)
        def is_file(self, follow_symlinks=True):
            return _compat_os.path.isfile(self.path)
        def stat(self, follow_symlinks=True):
            return _compat_os.stat(self.path)
    class _CompatScandir(object):
        def __init__(self, path):
            self.path = path
            self.entries = [_CompatDirEntry(path, name) for name in _compat_os.listdir(path)]
        def __iter__(self):
            return iter(self.entries)
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc, tb):
            return False
    def _compat_scandir(path="."):
        return _CompatScandir(path)
    _compat_os.scandir = _compat_scandir
try:
    import subprocess as _compat_subprocess
    if not hasattr(_compat_subprocess, "run"):
        def _compat_subprocess_run(args, **kwargs):
            timeout = kwargs.pop("timeout", None)
            check = kwargs.pop("check", False)
            input_data = kwargs.pop("input", None)
            proc = _compat_subprocess.Popen(args, **kwargs)
            try:
                stdout, stderr = proc.communicate(input=input_data, timeout=timeout)
            except TypeError:
                stdout, stderr = proc.communicate(input=input_data)
            if check and proc.returncode:
                raise _compat_subprocess.CalledProcessError(proc.returncode, args, stdout, stderr)
            return _compat_subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)
        _compat_subprocess.run = _compat_subprocess_run
except Exception:
    pass
'''

PY2_PRELUDE = '''from __future__ import print_function
import sys as _c_sys
import os as _c_os
import types as _c_types
import binascii as _c_binascii
import base64 as _c_base64
import random as _c_random
import time as _c_time
if not hasattr(_c_time, "monotonic"):
    _c_time.monotonic = _c_time.time
try:
    import urllib as _c_urllib
except Exception:
    _c_urllib = None
try:
    import urllib2 as _c_urllib2
except Exception:
    import urllib.request as _c_urllib2
try:
    import urlparse as _c_urlparse
except Exception:
    import urllib.parse as _c_urlparse
try:
    import __builtin__ as _c_builtins
except Exception:
    import builtins as _c_builtins

# Python 2 has no secrets module.
class _CompatSecrets(object):
    @staticmethod
    def token_hex(n=32):
        return _c_binascii.hexlify(_c_os.urandom(int(n))).decode("ascii")
    @staticmethod
    def token_bytes(n=32):
        return _c_os.urandom(int(n))
    @staticmethod
    def token_urlsafe(n=32):
        return _c_base64.urlsafe_b64encode(_c_os.urandom(int(n))).rstrip(b"=").decode("ascii")
    @staticmethod
    def randbelow(n):
        n = int(n)
        if n <= 0:
            raise ValueError("n must be positive")
        return _c_random.SystemRandom().randrange(n)
try:
    import secrets as _c_real_secrets
except Exception:
    _c_sys.modules["secrets"] = _CompatSecrets

# urllib.request / urllib.parse compatibility.
class _CompatUrlResponse(object):
    def __init__(self, response):
        self._response = response
    def __enter__(self):
        return self._response
    def __exit__(self, exc_type, exc, tb):
        try:
            self._response.close()
        except Exception:
            pass
        return False
    def __getattr__(self, name):
        return getattr(self._response, name)

def _compat_urlopen(url, data=None, timeout=None, **kwargs):
    if data is None and "data" in kwargs:
        data = kwargs.get("data")
    if timeout is None:
        timeout = kwargs.get("timeout")
    if data is None:
        response = _c_urllib2.urlopen(url, timeout=timeout)
    else:
        response = _c_urllib2.urlopen(url, data, timeout=timeout)
    return _CompatUrlResponse(response)

_c_req_mod = _c_types.ModuleType("urllib.request")
_c_req_mod.urlopen = _compat_urlopen
_c_req_mod.Request = _c_urllib2.Request
_c_req_mod.build_opener = _c_urllib2.build_opener
_c_req_mod.ProxyHandler = _c_urllib2.ProxyHandler
_c_parse_mod = _c_types.ModuleType("urllib.parse")
if not hasattr(_c_urlparse, "urlsplit"):
    _c_urlparse.urlsplit = _c_urlparse.urlparse
_c_parse_mod.urlsplit = _c_urlparse.urlsplit
_c_parse_mod.urlparse = _c_urlparse.urlparse
_c_parse_mod.urlencode = getattr(_c_urllib, "urlencode", getattr(_c_urlparse, "urlencode", None))
_c_parse_mod.quote = getattr(_c_urllib, "quote", getattr(_c_urlparse, "quote", None))
if _c_sys.version_info[0] < 3:
    if _c_urllib is not None:
        _c_urllib.request = _c_req_mod
        _c_urllib.parse = _c_parse_mod
    _c_sys.modules["urllib.request"] = _c_req_mod
    _c_sys.modules["urllib.parse"] = _c_parse_mod

# threading.Thread(daemon=...) compatibility for Python 2.7.
try:
    import threading as _c_threading
    if _c_sys.version_info[0] < 3:
        _c_orig_thread = _c_threading.Thread
        class _CompatThread(_c_orig_thread):
            def __init__(self, *args, **kwargs):
                daemon = kwargs.pop("daemon", None)
                _c_orig_thread.__init__(self, *args, **kwargs)
                if daemon is not None:
                    self.daemon = bool(daemon)
        _c_threading.Thread = _CompatThread
        if not hasattr(_c_threading, "get_ident"):
            _c_threading.get_ident = getattr(_c_threading, "_get_ident", lambda: _c_threading.current_thread().ident)
except Exception:
    pass

# socket context manager shim.
try:
    import socket as _c_socket
    if not hasattr(_c_socket.socket, "__enter__"):
        class _CompatSocket(_c_socket.socket):
            def __enter__(self):
                return self
            def __exit__(self, exc_type, exc, tb):
                self.close()
                return False
        _c_socket.socket = _CompatSocket
except Exception:
    pass

# os.scandir / os.makedirs(exist_ok=) shims.
if not hasattr(_c_os, "scandir"):
    class _CompatDirEntry(object):
        def __init__(self, path, name):
            self.path = _c_os.path.join(path, name)
            self.name = name
        def is_dir(self, follow_symlinks=True):
            return _c_os.path.isdir(self.path)
        def is_file(self, follow_symlinks=True):
            return _c_os.path.isfile(self.path)
        def stat(self, follow_symlinks=True):
            return _c_os.stat(self.path)
    class _CompatScandir(object):
        def __init__(self, path):
            self.path = path
            self.entries = [_CompatDirEntry(path, name) for name in _c_os.listdir(path)]
        def __iter__(self):
            return iter(self.entries)
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc, tb):
            return False
    def _compat_scandir(path="."):
        return _CompatScandir(path)
    _c_os.scandir = _compat_scandir
_orig_makedirs = _c_os.makedirs
def _compat_makedirs(name, mode=511, exist_ok=False):
    if not exist_ok:
        return _orig_makedirs(name, mode)
    try:
        return _orig_makedirs(name, mode)
    except OSError:
        if not _c_os.path.isdir(name):
            raise
_c_os.makedirs = _compat_makedirs

# stat.filemode compatibility (Python 2.7).
try:
    import stat as _c_stat
    if not hasattr(_c_stat, "filemode"):
        def _compat_filemode(mode):
            mode = int(mode)
            if _c_stat.S_ISDIR(mode):
                kind = "d"
            elif _c_stat.S_ISLNK(mode):
                kind = "l"
            elif _c_stat.S_ISCHR(mode):
                kind = "c"
            elif _c_stat.S_ISBLK(mode):
                kind = "b"
            elif _c_stat.S_ISFIFO(mode):
                kind = "p"
            elif _c_stat.S_ISSOCK(mode):
                kind = "s"
            else:
                kind = "-"
            chars = [kind]
            for bit, char in (
                (_c_stat.S_IRUSR, "r"), (_c_stat.S_IWUSR, "w"), (_c_stat.S_IXUSR, "x"),
                (_c_stat.S_IRGRP, "r"), (_c_stat.S_IWGRP, "w"), (_c_stat.S_IXGRP, "x"),
                (_c_stat.S_IROTH, "r"), (_c_stat.S_IWOTH, "w"), (_c_stat.S_IXOTH, "x"),
            ):
                chars.append(char if (mode & bit) else "-")
            if mode & _c_stat.S_ISUID:
                chars[3] = "s" if chars[3] == "x" else "S"
            if mode & _c_stat.S_ISGID:
                chars[6] = "s" if chars[6] == "x" else "S"
            if mode & _c_stat.S_ISVTX:
                chars[9] = "t" if chars[9] == "x" else "T"
            return "".join(chars)
        _c_stat.filemode = _compat_filemode
except Exception:
    pass

# shutil.which compatibility (Python 2.7).
try:
    import shutil as _c_shutil
    if not hasattr(_c_shutil, "which"):
        def _compat_which(cmd, mode=0, path=None):
            cmd = str(cmd)
            if _c_os.path.dirname(cmd):
                return cmd if _c_os.path.isfile(cmd) and _c_os.access(cmd, _c_os.X_OK) else None
            search = path if path is not None else _c_os.environ.get("PATH", "")
            for directory in search.split(_c_os.pathsep):
                if not directory:
                    continue
                candidate = _c_os.path.join(directory, cmd)
                if _c_os.path.isfile(candidate) and _c_os.access(candidate, _c_os.X_OK):
                    return candidate
                if _c_os.name == "nt" and not candidate.lower().endswith(".exe"):
                    exe = candidate + ".exe"
                    if _c_os.path.isfile(exe) and _c_os.access(exe, _c_os.X_OK):
                        return exe
            return None
        _c_shutil.which = _compat_which
except Exception:
    pass

# io-aware open() so open(..., encoding="utf-8") works on Python 2.
_orig_open = _c_builtins.open
def _compat_open(file, mode="r", buffering=-1, encoding=None, errors=None, newline=None, closefd=True):
    if encoding is not None or errors is not None:
        import io as _c_io
        return _c_io.open(file, mode, buffering, encoding or "utf-8", errors, newline, closefd)
    return _orig_open(file, mode, buffering)
_c_builtins.open = _compat_open

# os.set_inheritable compatibility (Python 2.7).
try:
    if not hasattr(_c_os, "set_inheritable") and _c_os.name != "nt":
        import fcntl as _c_fcntl
        def _compat_set_inheritable(fd, inheritable):
            flags = _c_fcntl.fcntl(int(fd), _c_fcntl.F_GETFD)
            if inheritable:
                flags &= ~_c_fcntl.FD_CLOEXEC
            else:
                flags |= _c_fcntl.FD_CLOEXEC
            _c_fcntl.fcntl(int(fd), _c_fcntl.F_SETFD, flags)
        _c_os.set_inheritable = _compat_set_inheritable
except Exception:
    pass

# subprocess.run / DEVNULL compatibility.
try:
    import subprocess as _c_subprocess
    if not hasattr(_c_subprocess, "DEVNULL"):
        _c_subprocess.DEVNULL = _orig_open(_c_os.devnull, "wb")
    if not hasattr(_c_subprocess, "TimeoutExpired"):
        class _CompatTimeoutExpired(Exception):
            def __init__(self, cmd, timeout, output=None, stderr=None):
                self.cmd = cmd
                self.timeout = timeout
                self.output = output
                self.stderr = stderr
                Exception.__init__(self, "Command timed out after %s seconds" % (timeout,))
        _c_subprocess.TimeoutExpired = _CompatTimeoutExpired
    if not hasattr(_c_subprocess, "run"):
        class _CompatCompleted(object):
            def __init__(self, args, returncode, stdout=None, stderr=None):
                self.args = args
                self.returncode = returncode
                self.stdout = stdout
                self.stderr = stderr
        def _compat_subprocess_run(args, **kwargs):
            timeout = kwargs.pop("timeout", None)
            check = kwargs.pop("check", False)
            input_data = kwargs.pop("input", None)
            proc = _c_subprocess.Popen(args, **kwargs)
            try:
                stdout, stderr = proc.communicate(input=input_data, timeout=timeout)
            except TypeError:
                stdout, stderr = proc.communicate(input=input_data)
            if check and proc.returncode:
                raise _c_subprocess.CalledProcessError(proc.returncode, args, stdout, stderr)
            return _CompatCompleted(args, proc.returncode, stdout, stderr)
        _c_subprocess.run = _compat_subprocess_run
    if _c_sys.version_info[0] < 3:
        _orig_popen = _c_subprocess.Popen
        class _CompatPopen(_orig_popen):
            def __init__(self, *args, **kwargs):
                pass_fds = kwargs.pop("pass_fds", None)
                start_new_session = kwargs.pop("start_new_session", False)
                kwargs.pop("encoding", None)
                kwargs.pop("errors", None)
                text_mode = kwargs.pop("text", None)
                if text_mode and "universal_newlines" not in kwargs:
                    kwargs["universal_newlines"] = True
                if start_new_session and _c_os.name != "nt" and kwargs.get("preexec_fn") is None and hasattr(_c_os, "setsid"):
                    kwargs["preexec_fn"] = _c_os.setsid
                if pass_fds:
                    kwargs["close_fds"] = False
                _orig_popen.__init__(self, *args, **kwargs)

            def communicate(self, input=None, timeout=None):
                if timeout is None:
                    return _orig_popen.communicate(self, input=input)
                import threading as _comm_threading
                result = {}
                def _worker():
                    try:
                        result["value"] = _orig_popen.communicate(self, input=input)
                    except BaseException as exc:
                        result["error"] = exc
                thread = _comm_threading.Thread(target=_worker)
                thread.daemon = True
                thread.start()
                thread.join(float(timeout))
                if thread.is_alive():
                    try:
                        self.kill()
                    except Exception:
                        pass
                    thread.join(5.0)
                    raise _c_subprocess.TimeoutExpired(getattr(self, "args", None), timeout)
                if "error" in result:
                    raise result["error"]
                return result.get("value", (None, None))
        _c_subprocess.Popen = _CompatPopen
except Exception:
    pass

# Minimal concurrent.futures fallback for Python 2.
try:
    import concurrent.futures as _c_futures_real
except Exception:
    _c_concurrent = _c_types.ModuleType("concurrent")
    _c_futures = _c_types.ModuleType("concurrent.futures")
    class _CompatFuture(object):
        def __init__(self, fn, args, kwargs):
            self.fn = fn
            self.args = args
            self.kwargs = kwargs
            self.value = None
            self.exc = None
        def result(self):
            if self.exc is not None:
                raise self.exc
            return self.value
    class _CompatThreadPoolExecutor(object):
        def __init__(self, max_workers=1):
            self.max_workers = max(1, int(max_workers or 1))
            self._futures = []
        def submit(self, fn, *args, **kwargs):
            import threading as _c_threading
            future = _CompatFuture(fn, args, kwargs)
            def worker():
                try:
                    future.value = fn(*args, **kwargs)
                except Exception as exc:
                    future.exc = exc
            thread = _c_threading.Thread(target=worker)
            thread.daemon = True
            self._futures.append(thread)
            thread.start()
            return future
        def shutdown(self, wait=True):
            for thread in self._futures:
                if wait:
                    thread.join()
        def __enter__(self):
            return self
        def __exit__(self, exc_type, exc, tb):
            self.shutdown(wait=True)
            return False
    def _compat_as_completed(futures):
        return iter(list(futures))
    _c_futures.ThreadPoolExecutor = _CompatThreadPoolExecutor
    _c_futures.as_completed = _compat_as_completed
    _c_concurrent.futures = _c_futures
    _c_sys.modules["concurrent"] = _c_concurrent
    _c_sys.modules["concurrent.futures"] = _c_futures

# Minimal selectors fallback (used by multiplexed reverse SOCKS tunnels).
try:
    import selectors as _c_selectors_real
except Exception:
    _c_selectors = _c_types.ModuleType("selectors")
    _c_selectors.EVENT_READ = 1
    _c_selectors.EVENT_WRITE = 2
    class _CompatSelectorKey(object):
        def __init__(self, fileobj, events, data):
            self.fileobj = fileobj
            self.fd = fileobj.fileno()
            self.events = events
            self.data = data
    class _CompatDefaultSelector(object):
        def __init__(self):
            self._map = {}
        def register(self, fileobj, events, data=None):
            key = _CompatSelectorKey(fileobj, events, data)
            self._map[fileobj.fileno()] = key
        def modify(self, fileobj, events, data=None):
            if fileobj.fileno() not in self._map:
                raise KeyError("not registered")
            self.register(fileobj, events, data)
        def unregister(self, fileobj):
            return self._map.pop(fileobj.fileno())
        def select(self, timeout=None):
            import select as _c_select
            if not self._map:
                return []
            rlist = [key.fileobj for key in self._map.values() if key.events & 1]
            wlist = [key.fileobj for key in self._map.values() if key.events & 2]
            ready_r, ready_w, _ = _c_select.select(rlist, wlist, [], timeout)
            out = []
            for key in self._map.values():
                mask = 0
                if key.fileobj in ready_r:
                    mask |= 1
                if key.fileobj in ready_w:
                    mask |= 2
                if mask:
                    out.append((key, mask))
            return out
        def close(self):
            self._map = {}
    _c_selectors.DefaultSelector = _CompatDefaultSelector
    _c_sys.modules["selectors"] = _c_selectors

# http.client / HTTPSHandler compatibility for TLS helper code.
try:
    try:
        import httplib as _c_httplib
    except Exception:
        import http.client as _c_httplib
    import ssl as _c_ssl
    if not hasattr(_c_ssl, "create_default_context"):
        class _CompatSSLContext(object):
            check_hostname = False
            verify_mode = 0
        def _compat_create_default_context(*args, **kwargs):
            return _CompatSSLContext()
        _c_ssl.create_default_context = _compat_create_default_context
    if hasattr(_c_urllib2, "HTTPSHandler"):
        _c_req_mod.HTTPSHandler = _c_urllib2.HTTPSHandler
    if hasattr(_c_urllib2, "HTTPHandler"):
        _c_req_mod.HTTPHandler = _c_urllib2.HTTPHandler
    if _c_sys.version_info[0] < 3:
        _c_http_pkg = _c_types.ModuleType("http")
        _c_http_client = _c_types.ModuleType("http.client")
        for _c_attr in ("HTTPConnection", "HTTPResponse", "HTTPException"):
            if hasattr(_c_httplib, _c_attr):
                setattr(_c_http_client, _c_attr, getattr(_c_httplib, _c_attr))
        if hasattr(_c_httplib, "HTTPSConnection"):
            class _CompatHTTPSConnection(_c_httplib.HTTPSConnection):
                def __init__(self, host, port=None, key_file=None, cert_file=None,
                             strict=None, timeout=None, source_address=None, context=None):
                    try:
                        _c_httplib.HTTPSConnection.__init__(
                            self, host, port, key_file, cert_file, strict, timeout, source_address
                        )
                    except TypeError:
                        _c_httplib.HTTPSConnection.__init__(self, host, port, timeout=timeout)
            _c_http_client.HTTPSConnection = _CompatHTTPSConnection
        _c_http_pkg.client = _c_http_client
        _c_sys.modules["http"] = _c_http_pkg
        _c_sys.modules["http.client"] = _c_http_client
    if not hasattr(_c_os, "replace"):
        _c_os.replace = _c_os.rename
except Exception:
    pass

# Compatibility helpers used by the Python 2 source rewriter.  eval() with a
# code object executes exec-mode code on both Python 2 and Python 3, so this
# prelude remains syntactically valid for the server-side sanitizer/compiler.
try:
    from types import CodeType as _CompatCodeType
except Exception:
    _CompatCodeType = type(compile("", "<compat>", "exec"))

def _compat_exec(code, globals_=None, locals_=None):
    if globals_ is None:
        globals_ = globals()
    if locals_ is None:
        locals_ = globals_
    if not isinstance(code, _CompatCodeType):
        code = compile(code, "<compat-exec>", "exec")
    eval(code, globals_, locals_)

def _compat_bytes(values):
    return "".join(chr(int(item)) for item in values)

def _compat_unhexlify(value):
    return _c_binascii.unhexlify(value)

def _compat_hexlify(value):
    return _c_binascii.hexlify(value)

def _compat_int_from_bytes(value, byteorder="big"):
    if isinstance(value, bytearray):
        value = str(value)
    order = "big" if str(byteorder or "big").lower().startswith("big") else "little"
    result = 0
    for item in value:
        if isinstance(item, int):
            number = item
        else:
            number = ord(item)
        if order == "big":
            result = (result << 8) | number
        else:
            result |= number << (8 * len(value))
    if order == "little":
        # Recompute directly for little endian.
        result = 0
        for index, item in enumerate(value):
            number = item if isinstance(item, int) else ord(item)
            result |= number << (8 * index)
    return result

def _compat_int_to_bytes(value, length, byteorder="big"):
    number = int(value)
    length = int(length)
    order = "big" if str(byteorder or "big").lower().startswith("big") else "little"
    out = []
    for index in range(length):
        out.append(chr((number >> (8 * (length - 1 - index))) & 255) if order == "big" else chr((number >> (8 * index)) & 255))
    return "".join(out)

try:
    if not hasattr(_c_urlparse, "urlsplit"):
        _c_urlparse.urlsplit = _c_urlparse.urlparse
except Exception:
    pass
try:
    import hmac as _c_hmac
    if not hasattr(_c_hmac, "compare_digest"):
        def _compat_compare_digest(a, b):
            if len(a) != len(b):
                return False
            result = 0
            for x, y in zip(a, b):
                result |= (ord(x) if not isinstance(x, int) else x) ^ (ord(y) if not isinstance(y, int) else y)
            return result == 0
        _c_hmac.compare_digest = _compat_compare_digest
except Exception:
    pass
'''


def _line_offsets(source: str) -> list[int]:
    starts = []
    total = 0
    for line in source.splitlines(keepends=True):
        starts.append(total)
        total += len(line)
    return starts


def _char_col(line: str, byte_col: int) -> int:
    raw = line.encode("utf-8")
    if byte_col <= 0:
        return 0
    return len(raw[:byte_col].decode("utf-8", "ignore"))


def _node_span(node: ast.AST, source: str, lines: list[str], starts: list[int]) -> tuple[int, int]:
    start_line = int(getattr(node, "lineno", 1))
    end_line = int(getattr(node, "end_lineno", start_line) or start_line)
    start_col = _char_col(lines[start_line - 1], int(getattr(node, "col_offset", 0)))
    end_col = _char_col(lines[end_line - 1], int(getattr(node, "end_col_offset", 0)))
    return starts[start_line - 1] + start_col, starts[end_line - 1] + end_col


def _source_segment(node: ast.AST, source: str, lines: list[str], starts: list[int]) -> str:
    start, end = _node_span(node, source, lines, starts)
    return source[start:end]


def _joined_expr(node: ast.JoinedStr, source: str, lines: list[str], starts: list[int]) -> str:
    parts: list[str] = []
    for value in node.values:
        if isinstance(value, ast.Constant) and isinstance(value.value, str):
            parts.append(repr(value.value))
            continue
        if not isinstance(value, ast.FormattedValue):
            segment = _source_segment(value, source, lines, starts)
            parts.append("str(" + segment + ")")
            continue
        expr = _source_segment(value.value, source, lines, starts)
        if "f\"" in expr or "f'" in expr:
            expr = transform_fstrings(expr)
        conversion = int(getattr(value, "conversion", -1))
        if conversion == 114:
            converted = "repr(" + expr + ")"
        elif conversion == 115:
            converted = "str(" + expr + ")"
        elif conversion == 97:
            converted = "ascii(" + expr + ")"
        else:
            converted = expr
        format_spec = getattr(value, "format_spec", None)
        if format_spec is not None:
            spec_expr = _joined_expr(format_spec, source, lines, starts)
            parts.append("format(" + converted + ", " + spec_expr + ")")
        elif conversion in (114, 115, 97):
            parts.append(converted)
        else:
            parts.append("str(" + expr + ")")
    if not parts:
        return "''"
    if len(parts) == 1:
        return parts[0]
    return "(" + " + ".join(parts) + ")"


def transform_fstrings(source: str) -> str:
    """Rewrite Python f-strings into .format()/str() expressions."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source
    lines = source.splitlines(keepends=True)
    starts = _line_offsets(source)
    joined_nodes = []
    for node in ast.walk(tree):
        if isinstance(node, ast.JoinedStr):
            start, end = _node_span(node, source, lines, starts)
            joined_nodes.append((start, end, node))
    if not joined_nodes:
        return source
    joined_nodes.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    outermost = []
    last_end = -1
    for start, end, node in joined_nodes:
        if start < last_end:
            continue
        outermost.append((start, end, node))
        last_end = end
    result = source
    for start, end, node in reversed(outermost):
        replacement = _joined_expr(node, source, lines, starts)
        result = result[:start] + replacement + result[end:]
    return result


def _replace_exec_calls(source: str) -> str:
    """Replace ``exec(...)`` calls without touching string literals/comments."""
    import io
    import tokenize

    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except Exception:
        return re.sub(r"\bexec\s*\(", "_compat_exec(", source)
    lines = source.splitlines(keepends=True)
    starts = _line_offsets(source)
    positions = []
    for index, token in enumerate(tokens):
        if token.type != tokenize.NAME or token.string != "exec":
            continue
        for following in tokens[index + 1:]:
            if following.type in {
                tokenize.NL, tokenize.NEWLINE, tokenize.COMMENT,
                tokenize.INDENT, tokenize.DEDENT, tokenize.ENCODING,
            }:
                continue
            if following.type == tokenize.OP and following.string == "(":
                positions.append(token)
            break
    result = source
    for token in reversed(positions):
        start_row, start_col = token.start
        end_row, end_col = token.end
        start = starts[start_row - 1] + start_col
        end = starts[end_row - 1] + end_col
        result = result[:start] + "_compat_exec" + result[end:]
    return result


def _rewrite_nonlocal_to_containers(source: str) -> str:
    """Rewrite nested-function ``nonlocal`` cells into mutable one-item lists.

    Python 2 has no ``nonlocal`` statement.  For each function whose nested
    functions declare nonlocal names, allocate ``_py2cell_<name> = [value]`` in
    the enclosing function and replace references in that subtree with
    ``_py2cell_<name>[0]``.  This keeps closure mutation semantics without
    changing user-visible variable values.
    """
    if "nonlocal " not in source:
        return source
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return source

    class CellTransformer(ast.NodeTransformer):
        def __init__(self, names):
            self.names = set(names)

        def visit_Nonlocal(self, node):
            return ast.copy_location(ast.Pass(), node)

        def visit_Name(self, node):
            if node.id in self.names:
                replacement = ast.Subscript(
                    value=ast.Name(id="_py2cell_" + node.id, ctx=ast.Load()),
                    slice=ast.Constant(value=0),
                    ctx=node.ctx,
                )
                return ast.copy_location(replacement, node)
            return node

    class FunctionRewriter(ast.NodeTransformer):
        def visit_FunctionDef(self, node):
            child_names = set()
            for statement in node.body:
                if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    for sub in ast.walk(statement):
                        if isinstance(sub, ast.Nonlocal):
                            child_names.update(sub.names)
            if child_names:
                params = {arg.arg for arg in list(node.args.args) + list(node.args.kwonlyargs)}
                transformer = CellTransformer(child_names)
                node.body = [transformer.visit(statement) for statement in node.body]
                wrappers = []
                for name in sorted(child_names):
                    initial = ast.Name(id=name, ctx=ast.Load()) if name in params else ast.Constant(value=None)
                    wrappers.append(ast.Assign(
                        targets=[ast.Name(id="_py2cell_" + name, ctx=ast.Store())],
                        value=ast.List(elts=[initial], ctx=ast.Load()),
                    ))
                node.body = wrappers + node.body
            return self.generic_visit(node)

        visit_AsyncFunctionDef = visit_FunctionDef

    tree = FunctionRewriter().visit(tree)

    class StripNonlocal(ast.NodeTransformer):
        def visit_Nonlocal(self, node):
            return ast.copy_location(ast.Pass(), node)

    tree = StripNonlocal().visit(tree)
    ast.fix_missing_locations(tree)
    return ast.unparse(tree)


def _python2_syntax(source: str) -> str:
    text = transform_fstrings(source)
    if "nonlocal " in text:
        text = _rewrite_nonlocal_to_containers(text)
    # Remove exception chaining syntax (Python 2 has no ``raise ... from``).
    text = re.sub(r"(?m)^(\s*raise\b[^\n]*?)\s+from\s+[A-Za-z_][A-Za-z0-9_.]*\s*$", r"\1", text)
    # Python 2 has no exec() function; route calls to the prelude helper while
    # leaving string literals such as child process loaders untouched.
    text = _replace_exec_calls(text)
    # bytes([..]) / int.from_bytes / int.to_bytes / bytes.fromhex / bytes.hex
    text = re.sub(r"\bbytes\s*\(\s*\[([^\]]*)\]\s*\)", r"_compat_bytes([\1])", text)
    text = re.sub(r"\bint\.from_bytes\s*\(", "_compat_int_from_bytes(", text)
    text = re.sub(r"\bbytes\.fromhex\s*\(", "_compat_unhexlify(", text)
    text = re.sub(r"([A-Za-z_][A-Za-z0-9_\.]*?)\.to_bytes\(\s*([^,()]+?)\s*,\s*(['\"](?:little|big)['\"])\s*\)", r"_compat_int_to_bytes(\1, \2, \3)", text)
    text = re.sub(r"([A-Za-z_][A-Za-z0-9_\.]*\([^()\n]*\))\.hex\(\)", r"_compat_hexlify(\1)", text)
    text = re.sub(r"([A-Za-z_][A-Za-z0-9_\.]*?)\.hex\(\)", r"_compat_hexlify(\1)", text)
    # Python 2 requires new-style classes for properties/descriptors.
    text = re.sub(r"(?m)^(\s*)class\s+([A-Za-z_][A-Za-z0-9_]*)\s*:", r"\1class \2(object):", text)
    # Common Python 3 keyword-only compatibility shims.
    text = re.sub(r"\bFileNotFoundError\b", "OSError", text)
    text = re.sub(r"\bTimeoutError\b", "OSError", text)
    return text


def _legacy_py3_syntax(source: str) -> str:
    # Python 3.4 already supports exception chaining and exec(); only f-strings
    # are rewritten here.  The prelude supplies secrets/scandir/subprocess shims.
    return transform_fstrings(source)


def compat_prelude(profile: str) -> str:
    if profile == "py3_legacy":
        return LEGACY_PY3_PRELUDE
    if profile == "py2":
        return PY2_PRELUDE
    return ""


def transform_source(source: str, profile: str = "py3_modern", include_prelude: bool = False) -> str:
    value = str(source or "")
    profile = str(profile or "py3_modern")
    if profile == "py3_modern":
        return value
    if profile == "py3_legacy":
        rewritten = _legacy_py3_syntax(value)
        return (LEGACY_PY3_PRELUDE + "\n" + rewritten) if include_prelude else rewritten
    if profile == "py2":
        rewritten = _python2_syntax(value)
        return (PY2_PRELUDE + "\n" + rewritten) if include_prelude else rewritten
    raise ValueError("unknown python compatibility profile: " + profile)
