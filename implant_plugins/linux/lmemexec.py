import gzip
import hashlib
import io
import os
import platform
import shlex
import signal
import subprocess
import urllib.parse
import urllib.request
import zlib

PLUGIN = {
    "name": "Linux 内存执行 ELF",
    "commands": ["lmemexec"],
    "platform": "linux",
    "risk": "R3",
    "description": "Read or download an ELF executable into memory and execute it from an anonymous memfd without writing it to disk",
    "write_disk": False,
}


def _source(args):
    max_bytes = max(1, min(int(args.get("max_bytes", 128 * 1024 * 1024)), 512 * 1024 * 1024))
    mode = str(args.get("mode") or "").strip().lower()
    url = str(args.get("url") or args.get("download_url") or args.get("server_url") or "").strip()
    path = str(args.get("path") or args.get("local_path") or args.get("server_path") or args.get("file_path") or args.get("source") or "").strip()
    if not url and path.startswith(("http://", "https://")):
        url, path = path, ""
    if mode == "url" or (not mode and url):
        if not url:
            raise ValueError("url is required for url mode")
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("url mode requires an http/https URL")
        request = urllib.request.Request(url)
        with urllib.request.urlopen(request, timeout=30) as response:
            data = response.read(max_bytes + 1)
        source = url
        selected_mode = "url"
    else:
        if mode not in {"", "path", "local"}:
            raise ValueError("mode must be path or url")
        if not path:
            raise ValueError("path or url is required")
        source = os.path.abspath(os.path.expanduser(path))
        with open(source, "rb") as handle:
            data = handle.read(max_bytes + 1)
        selected_mode = "path"
    if len(data) > max_bytes:
        raise ValueError(f"executable exceeds max_bytes ({max_bytes})")
    return selected_mode, source, data


def _decompress(data, args, max_bytes):
    mode = str(args.get("compression") or args.get("encoding") or "").strip().lower()
    if mode in {"", "none", "raw"}:
        return data
    try:
        if mode in {"zlib", "deflate"}:
            obj = zlib.decompressobj()
            result = obj.decompress(data, max_bytes + 1)
            if len(result) > max_bytes or obj.unconsumed_tail:
                raise ValueError("decompressed executable exceeds max_bytes")
            tail = obj.flush()
            if len(result) + len(tail) > max_bytes:
                raise ValueError("decompressed executable exceeds max_bytes")
            result += tail
        elif mode in {"gzip", "gz"}:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
                result = gz.read(max_bytes + 1)
                if len(result) > max_bytes or gz.read(1):
                    raise ValueError("decompressed executable exceeds max_bytes")
        else:
            raise ValueError(f"unsupported compression: {mode}")
    except Exception as exc:
        raise ValueError(f"decompression failed: {exc}") from exc
    return result


def _extra_args(args):
    raw = args.get("argv") if args.get("argv") is not None else args.get("exec_args")
    if raw is None:
        return []
    if isinstance(raw, str):
        return shlex.split(raw)
    if isinstance(raw, (list, tuple)):
        return [str(item) for item in raw]
    return [str(raw)]


def _load_ctypes():
    try:
        import ctypes
        if not hasattr(ctypes, "CDLL"):
            return None
        return ctypes
    except Exception:
        return None


def _memfd_create(name, flags=0):
    creator = getattr(os, "memfd_create", None)
    if creator is not None:
        return creator(name, flags)
    ctypes = _load_ctypes()
    if ctypes is not None:
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            symbol = getattr(libc, "memfd_create", None)
            if symbol is not None:
                symbol.argtypes = [ctypes.c_char_p, ctypes.c_uint]
                symbol.restype = ctypes.c_int
                fd = int(symbol(name.encode("utf-8"), int(flags)))
                if fd >= 0:
                    return fd
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err))
        except OSError:
            raise
        except Exception:
            pass
    machine = platform.machine().lower()
    syscall_numbers = {
        "x86_64": 319,
        "amd64": 319,
        "aarch64": 279,
        "arm64": 279,
        "i386": 356,
        "i686": 356,
        "armv7l": 385,
        "armv6l": 385,
    }
    number = syscall_numbers.get(machine)
    if number is None:
        raise OSError("memfd_create is unavailable on this Python/platform")
    if ctypes is None:
        raise OSError("memfd_create requires os.memfd_create or ctypes.CDLL")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    fd = int(libc.syscall(ctypes.c_long(number), ctypes.c_char_p(name.encode("utf-8")), ctypes.c_uint(int(flags))))
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return fd


def run(runtime, args):
    try:
        mode, source, data = _source(args)
        expected = str(args.get("expected_sha256") or "").strip().lower()
        if expected and hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("executable sha256 mismatch")
        max_bytes = max(1, min(int(args.get("max_bytes", 128 * 1024 * 1024)), 512 * 1024 * 1024))
        data = _decompress(data, args, max_bytes)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return {"ok": False, "error": "payload is not an ELF executable", "mode": mode, "source": source}
    raw_timeout = args.get("timeout", 60)
    try:
        timeout_value = 0.0 if raw_timeout in (None, "") else float(raw_timeout)
    except (TypeError, ValueError):
        return {"ok": False, "error": "timeout must be a number"}
    if timeout_value < 0:
        return {"ok": False, "error": "timeout must be >= 0"}
    timeout = None if timeout_value == 0 else max(0.5, min(timeout_value, 86400.0))
    extra = _extra_args(args)
    argv0 = str(args.get("argv0") or (os.path.basename(source) if mode == "path" else os.path.basename(urllib.parse.urlsplit(source).path) or "memexec"))
    fd = None
    try:
        fd = _memfd_create("memexec", 0)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write to memfd")
            view = view[written:]
        os.lseek(fd, 0, os.SEEK_SET)
        os.set_inheritable(fd, True)
        executable = f"/proc/self/fd/{fd}"
        argv = [argv0]
        argv.extend(extra)
        proc = subprocess.Popen(
            argv,
            executable=executable,
            pass_fds=(fd,),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=dict(os.environ),
            start_new_session=True,
        )
        tracked = False
        if callable(getattr(runtime, "track_process", None)):
            runtime.track_process(proc)
            tracked = True
        try:
            output, _ = proc.communicate(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            output, _ = proc.communicate()
            timed_out = True
        finally:
            if tracked and callable(getattr(runtime, "untrack_process", None)):
                runtime.untrack_process(proc)
        exit_code = proc.returncode
        if output and len(output) > 1024 * 1024:
            output = output[:1024 * 1024] + b"\n[output truncated at 1MB]"
    except Exception as exc:
        return {"ok": False, "error": f"memory execution failed: {exc}", "mode": mode, "source": source}
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    text = output.decode("utf-8", errors="replace") if output else ""
    if text:
        runtime.emit(text.rstrip("\n"))
    if timed_out and timeout is not None:
        runtime.emit(f"memory execution timed out after {timeout}s")
    result = {
        "ok": not timed_out and exit_code == 0,
        "mode": mode,
        "source": source,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "memory_only": True,
        "loader": "linux-memfd",
        "exit_code": exit_code,
        "timed_out": timed_out,
    }
    if exit_code not in (0, None) and not text:
        result["error"] = f"process exited with code {exit_code}"
    return result
