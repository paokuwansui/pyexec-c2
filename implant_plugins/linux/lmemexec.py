import gzip
import hashlib
import os
import shlex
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
            result = zlib.decompress(data)
        elif mode in {"gzip", "gz"}:
            result = gzip.decompress(data)
        else:
            raise ValueError(f"unsupported compression: {mode}")
    except Exception as exc:
        raise ValueError(f"decompression failed: {exc}") from exc
    if len(result) > max_bytes:
        raise ValueError(f"decompressed executable exceeds max_bytes ({max_bytes})")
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


def run(runtime, args):
    try:
        mode, source, data = _source(args)
        max_bytes = max(1, min(int(args.get("max_bytes", 128 * 1024 * 1024)), 512 * 1024 * 1024))
        data = _decompress(data, args, max_bytes)
    except Exception as exc:
        return {"ok": False, "error": str(exc)}
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return {"ok": False, "error": "payload is not an ELF executable", "mode": mode, "source": source}
    try:
        timeout = max(0.5, min(float(args.get("timeout", 60)), 3600))
    except (TypeError, ValueError):
        return {"ok": False, "error": "timeout must be a number"}
    extra = _extra_args(args)
    argv0 = str(args.get("argv0") or (os.path.basename(source) if mode == "path" else os.path.basename(urllib.parse.urlsplit(source).path) or "memexec"))
    fd = None
    try:
        fd = os.memfd_create("memexec", 0)
        os.write(fd, data)
        os.lseek(fd, 0, os.SEEK_SET)
        os.set_inheritable(fd, True)
        executable = f"/proc/self/fd/{fd}"
        proc = subprocess.Popen(
            [argv0, *extra],
            executable=executable,
            pass_fds=(fd,),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=dict(os.environ),
        )
        try:
            output, _ = proc.communicate(timeout=timeout)
            timed_out = False
        except subprocess.TimeoutExpired:
            proc.kill()
            output, _ = proc.communicate()
            timed_out = True
        exit_code = proc.returncode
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
    if timed_out:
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
