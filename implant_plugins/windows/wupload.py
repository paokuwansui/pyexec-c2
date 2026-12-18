import hashlib
import os
import urllib.request

PLUGIN = {
    "name": "Windows 文件下发",
    "commands": ["wupload"],
    "platform": "windows",
    "risk": "R2",
    "description": "Stream a server file from a random 61325 path to the target",
    "write_disk": True,
}


def _win_path(value):
    text = str(value or "").strip() or "."
    return os.path.abspath(os.path.expanduser(text.replace("/", "\\")))


def run(runtime, args):
    url = str(args.get("url", ""))
    path = _win_path(args.get("path", ""))
    max_bytes = int(args.get("max_bytes", 0) or 0)
    expected = str(args.get("expected_sha256", "") or "").lower()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    temp = path + ".part." + os.urandom(4).hex()
    digest = hashlib.sha256()
    total = 0
    try:
        with urllib.request.urlopen(url, timeout=300) as response, open(temp, "wb") as handle:
            while True:
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes and total > max_bytes:
                    raise ValueError("download exceeds max_bytes")
                digest.update(chunk)
                handle.write(chunk)
        actual = digest.hexdigest()
        if expected and actual != expected:
            raise ValueError("sha256 mismatch")
        os.replace(temp, path)
        return {"ok": True, "path": path, "bytes": total, "sha256": actual}
    except Exception:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
