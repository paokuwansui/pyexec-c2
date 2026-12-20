import base64
import hashlib
import http.client
import json
import os
import urllib.parse
from urllib.parse import urlsplit

PLUGIN = {
    "name": "Linux 文件收集",
    "commands": ["ldownload"],
    "platform": "linux",
    "risk": "R2",
    "description": "Stream a target file to server file management through a random 61325 path",
    "write_disk": False,
}


def run(runtime, args):
    path = os.path.abspath(os.path.expanduser(str(args.get("path", ""))))
    url = str(args.get("url", ""))
    max_bytes = int(args.get("max_bytes", 0) or 0)
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return {"error": "invalid transfer URL"}
    if parsed.scheme == "https":
        import ssl
        conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=300, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=300)
    target = parsed.path + (("?" + parsed.query) if parsed.query else "")
    digest = hashlib.sha256()
    sent = 0
    try:
        with open(path, "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            if max_bytes and size > max_bytes:
                return {"error": f"file exceeds max_bytes: {size} > {max_bytes}"}
            conn.putrequest("PUT", target)
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(size))
            conn.putheader("X-File-Name", urllib.parse.quote(os.path.basename(path), safe=""))
            conn.endheaders()
            while sent < size:
                chunk = handle.read(min(65536, size - sent))
                if not chunk:
                    raise RuntimeError("file changed size during upload")
                digest.update(chunk)
                conn.send(chunk)
                sent += len(chunk)
                runtime.emit(f"upload {sent}/{size} bytes")
        response = conn.getresponse()
        body = response.read()
        if response.status < 200 or response.status >= 300:
            raise RuntimeError(f"server rejected upload: HTTP {response.status}")
        try:
            result = json.loads(body.decode("utf-8"))
        except Exception:
            result = {}
        result.update({"local_path": path, "bytes": sent, "sha256": digest.hexdigest()})
        return result
    finally:
        conn.close()
