import base64
import binascii
import hashlib
import http.client
import os
import re
import ssl
import sys
import time

try:
    from urllib.parse import urlsplit, quote, unquote, urljoin
except Exception:
    from urlparse import urlsplit, urljoin
    from urllib import quote, unquote

PY2 = sys.version_info[0] < 3

PLUGIN = {
    "name": "Windows HTTP 请求 (curl)",
    "commands": ["curl"],
    "platform": "windows",
    "risk": "R2",
    "description": "Curl-like HTTP/HTTPS client with -o output, -T upload, headers, data, redirects and TLS options",
    "write_disk": True,
}


class CurlError(Exception):
    pass


def _b(value):
    if value is None:
        return b""
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, bytes):
        return value
    if PY2:
        return value.encode("utf-8", "replace") if isinstance(value, type(u"")) else str(value)
    return str(value).encode("utf-8", "replace")


def _t(value):
    if value is None:
        return ""
    if PY2:
        if isinstance(value, type(u"")):
            return value
        if isinstance(value, str):
            try:
                return value.decode("utf-8", "replace")
            except Exception:
                return value
        return unicode(value)
    return value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)


def _n(value):
    text = _t(value)
    return text.encode("utf-8", "replace") if PY2 else text


def _path(value):
    text = _t(value or "").strip()
    return os.path.abspath(os.path.expanduser(os.path.expandvars(text.replace("/", "\\"))))


def _list(value):
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _bool(value):
    return value if isinstance(value, bool) else _t(value).strip().lower() in {"1", "true", "yes", "on"}


def _int(value, default=0):
    try:
        return int(float(value)) if value not in (None, "") else default
    except Exception:
        return default


def _float(value, default=0.0):
    try:
        return float(value) if value not in (None, "") else default
    except Exception:
        return default


def _hex(size):
    raw = binascii.hexlify(os.urandom(int(size)))
    return raw if isinstance(raw, str) else raw.decode("ascii")


def _parse_url(value):
    text = _t(value).strip()
    if not text:
        raise CurlError("URL is required (usage: curl [options] <url>)")
    if "://" not in text:
        text = "http://" + text
    try:
        parsed = urlsplit(text)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            raise CurlError("unsupported URL scheme: " + scheme)
        if not parsed.hostname:
            raise CurlError("URL host is required")
        port = int(parsed.port or (443 if scheme == "https" else 80))
    except CurlError:
        raise
    except Exception as exc:
        raise CurlError("invalid URL: " + _t(exc))
    path = parsed.path or "/"
    target = path + (("?" + parsed.query) if parsed.query else "")
    return {
        "scheme": scheme, "host": parsed.hostname, "port": port, "path": path, "target": target,
        "user": unquote(_t(parsed.username or "")), "password": unquote(_t(parsed.password or "")),
    }


def _body(opts):
    upload = _t(opts.get("upload_file") or "").strip()
    if upload:
        if _list(opts.get("data")):
            raise CurlError("use either -T or -d, not both")
        full = _path(upload)
        if not os.path.isfile(full):
            raise CurlError("upload file not found: " + full)
        return {"mode": "file", "path": full, "size": os.path.getsize(full), "content_type": "application/octet-stream", "name": os.path.basename(full)}
    parts = []
    for item in _list(opts.get("data")):
        text = _t(item)
        if text.startswith("@"):
            full = _path(text[1:])
            if not os.path.isfile(full):
                raise CurlError("data file not found: " + full)
            with open(full, "rb") as handle:
                parts.append(handle.read())
        else:
            parts.append(_b(item))
    if not parts:
        return None
    data = b"&".join(parts)
    return {"mode": "bytes", "data": data, "size": len(data), "content_type": "application/x-www-form-urlencoded", "name": ""}


def _headers(opts, body, info, method):
    headers = []
    present = set()
    for raw in _list(opts.get("headers")):
        text = _t(raw)
        for line in ([part.strip() for part in text.splitlines() if part.strip()] if "\n" in text else [text.strip()]):
            if ":" not in line:
                raise CurlError("invalid header (expected Name: value): " + line)
            name, value = [part.strip() for part in line.split(":", 1)]
            if not name or name.lower() == "content-length":
                continue
            low = name.lower()
            if low in present:
                headers = [item for item in headers if item[0].lower() != low]
            headers.append([name, value])
            present.add(low)

    def add(name, value):
        if name.lower() not in present and value is not None and value != "":
            headers.append([name, value])
            present.add(name.lower())

    add("User-Agent", opts.get("user_agent") or "curl/8.0")
    add("Accept", "*/*")
    if opts.get("referer"):
        add("Referer", _t(opts.get("referer")))
    auth = _t(opts.get("user") or "")
    if not auth and info.get("user"):
        auth = info["user"] + ":" + info.get("password", "")
    if auth:
        if ":" not in auth:
            auth += ":"
        token = base64.b64encode(_b(auth))
        add("Authorization", "Basic " + (token if isinstance(token, str) else token.decode("ascii")))
    if body:
        add("Content-Type", body.get("content_type"))
        add("Content-Length", str(body.get("size", 0)))
    elif method in ("POST", "PUT", "PATCH"):
        add("Content-Length", "0")
    return headers


def _ssl_context(opts):
    if not hasattr(ssl, "create_default_context"):
        return None
    try:
        if opts.get("insecure"):
            maker = getattr(ssl, "_create_unverified_context", None)
            if maker is not None:
                return maker()
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            return context
        cafile = _t(opts.get("cacert") or "").strip()
        return ssl.create_default_context(cafile=_path(cafile)) if cafile else ssl.create_default_context()
    except Exception as exc:
        raise CurlError("TLS setup failed: " + _t(exc))


def _connection(info, opts, timeout):
    host = _n(info["host"])
    if info["scheme"] == "https":
        return http.client.HTTPSConnection(host, info["port"], timeout=timeout, context=_ssl_context(opts))
    return http.client.HTTPConnection(host, info["port"], timeout=timeout)


def _send(conn, method, target, headers, body, opts):
    has_host = any(item[0].lower() == "host" for item in headers)
    has_accept = any(item[0].lower() == "accept-encoding" for item in headers)
    conn.putrequest(_n(method), _n(target), skip_host=has_host, skip_accept_encoding=has_accept)
    for name, value in headers:
        conn.putheader(_n(name), _n(value))
    conn.endheaders()
    if not body:
        return conn.getresponse()
    if body["mode"] == "file":
        with open(body["path"], "rb") as handle:
            while True:
                chunk = handle.read(65536)
                if not chunk:
                    break
                conn.send(chunk)
    else:
        data = body["data"]
        for offset in range(0, len(data), 65536):
            conn.send(data[offset:offset + 65536])
    return conn.getresponse()


def _response_headers(response):
    try:
        raw = response.getheaders()
    except Exception:
        raw = []
    return [[_t(item[0]), _t(item[1])] for item in raw if isinstance(item, (list, tuple)) and len(item) >= 2]


def _header(headers, name):
    low = name.lower()
    for key, value in headers:
        if key.lower() == low:
            return value
    return ""


def _head_text(status, reason, headers):
    return ("HTTP/1.1 %s %s\n" % (status, reason or "")) + "".join("%s: %s\n" % (k, v) for k, v in headers) + "\n"


def _ensure_parent(path):
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        try:
            os.makedirs(parent)
        except OSError:
            if not os.path.isdir(parent):
                raise CurlError("cannot create output directory: " + parent)


def _replace(src, dst):
    try:
        os.replace(src, dst)
    except Exception:
        try:
            os.unlink(dst)
        except OSError:
            pass
        os.rename(src, dst)


def _write_atomic(path, data):
    _ensure_parent(path)
    temp = path + ".part." + _hex(4)
    try:
        with open(temp, "wb") as handle:
            handle.write(data)
        _replace(temp, path)
    except Exception:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def _stream_file(response, path, max_bytes, deadline):
    _ensure_parent(path)
    temp = path + ".part." + _hex(4)
    digest = hashlib.sha256()
    total = 0
    try:
        with open(temp, "wb") as handle:
            while True:
                if deadline and time.time() > deadline:
                    raise CurlError("operation timed out")
                chunk = response.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if max_bytes and total > max_bytes:
                    raise CurlError("response exceeds max_bytes")
                digest.update(chunk)
                handle.write(chunk)
        _replace(temp, path)
        return total, digest.hexdigest(), False
    except Exception:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def _read_inline(response, limit, deadline):
    chunks = []
    total = 0
    truncated = False
    while True:
        if deadline and time.time() > deadline:
            raise CurlError("operation timed out")
        chunk = response.read(65536)
        if not chunk:
            break
        if total + len(chunk) > limit:
            chunks.append(chunk[:limit - total])
            total = limit
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), total, truncated


def _perform(opts, runtime):
    url = _t(opts.get("url") or "").strip()
    if not url:
        raise CurlError("URL is required (usage: curl [options] <url>)")
    body = _body(opts)
    method = _t(opts.get("request") or "").strip().upper()
    if not method:
        method = "HEAD" if opts.get("head") else "GET" if opts.get("get") else "PUT" if opts.get("upload_file") else ("POST" if body else "GET")
    if opts.get("get") and body and body["mode"] == "bytes":
        text = _t(body["data"])
        if text:
            url += ("" if url.endswith(("?", "&")) else ("&" if "?" in url else "?")) + text
        body = None
        if not _t(opts.get("request") or "").strip():
            method = "GET"
    max_time = _float(opts.get("max_time"), 0.0)
    deadline = (time.time() + max_time) if max_time > 0 else 0.0
    follow = _bool(opts.get("follow"))
    max_redirects = max(0, _int(opts.get("max_redirects"), 10))
    initial = _parse_url(url)
    out_path = ""
    output = opts.get("output")
    if output is not None and _t(output).strip() != "-":
        out_path = _path(output) if _t(output).strip() else ""
    elif opts.get("remote_name"):
        name = re.sub(r'[<>:"/\\|?*]', "_", unquote(_t((initial.get("path") or "").rsplit("/", 1)[-1] or "index.html"))) or "index.html"
        out_path = _path(name)
    redirects = 0
    current = url
    while True:
        info = _parse_url(current)
        target = info["target"]
        if body and body["mode"] == "file" and target.split("?", 1)[0].endswith("/"):
            path_part, _, query_part = target.partition("?")
            target = path_part + quote(_t(body.get("name") or "upload"), safe="") + (("?" + query_part) if query_part else "")
        headers = _headers(opts, body, info, method)
        connect = _float(opts.get("connect_timeout"), 0.0)
        timeout = connect if connect > 0 else 60.0
        if deadline:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise CurlError("operation timed out")
            timeout = min(timeout, remaining)
        conn = _connection(info, opts, timeout)
        response = None
        try:
            response = _send(conn, method, target, headers, body, opts)
            status = int(getattr(response, "status", 0) or 0)
            reason = _t(getattr(response, "reason", ""))
            response_headers = _response_headers(response)
            location = _header(response_headers, "location")
            if follow and status in (301, 302, 303, 307, 308) and location:
                if redirects >= max_redirects:
                    raise CurlError("maximum redirects exceeded")
                if status == 303 or (status in (301, 302) and method == "POST"):
                    method, body = "GET", None
                current = urljoin(current, location)
                redirects += 1
                continue
            if _bool(opts.get("fail")) and status >= 400:
                return {"ok": False, "error": "HTTP %s %s" % (status, reason), "url": current, "method": method, "status": status, "reason": reason, "headers": response_headers, "redirects": redirects}
            head = _head_text(status, reason, response_headers)
            include = _bool(opts.get("include_headers")) or method == "HEAD"
            max_bytes = max(0, _int(opts.get("max_bytes"), 0))
            digest = ""
            truncated = False
            body_text = ""
            if method == "HEAD":
                total = 0
                if out_path:
                    _write_atomic(out_path, _b(head))
                display = "" if out_path else head
            elif out_path:
                total, digest, truncated = _stream_file(response, out_path, max_bytes, deadline)
                display = ""
            else:
                raw_body, total, truncated = _read_inline(response, max_bytes if max_bytes > 0 else 2 * 1024 * 1024, deadline)
                body_text = _t(raw_body)
                display = (head + body_text) if include else body_text
                if _bool(opts.get("verbose")) and not include:
                    display = head + display
            if out_path:
                if _bool(opts.get("verbose")):
                    runtime.emit(head.rstrip())
                if not _bool(opts.get("silent")):
                    runtime.emit("curl: saved %d bytes to %s (HTTP %s %s)" % (total, out_path, status, reason))
            elif display:
                runtime.emit(display)
            result = {"ok": True, "url": current, "method": method, "status": status, "reason": reason, "headers": response_headers, "headers_text": head, "content_type": _header(response_headers, "content-type"), "bytes": total, "redirects": redirects, "truncated": truncated}
            if out_path:
                result["output_path"] = out_path
                result["sha256"] = digest
            else:
                result["body"] = body_text
            if body and body["mode"] == "file":
                result["uploaded_bytes"] = body.get("size", 0)
                result["upload_file"] = body.get("name", "")
            return result
        finally:
            try:
                if response is not None:
                    response.close()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass


def run(runtime, args):
    args = args or {}
    try:
        unknown = [_t(item) for item in _list(args.get("unknown"))]
        if unknown:
            return {"ok": False, "error": "curl: unsupported option(s): " + " ".join(unknown)}
        opts = dict(args)
        for key in ("remote_name", "get", "head", "include_headers", "follow", "insecure", "silent", "fail", "verbose"):
            opts[key] = _bool(opts.get(key))
        if not opts.get("url") and opts.get("urls"):
            opts["url"] = _list(opts.get("urls"))[0]
        return _perform(opts, runtime)
    except CurlError as exc:
        return {"ok": False, "error": "curl: " + _t(exc)}
    except Exception as exc:
        return {"ok": False, "error": "curl: " + type(exc).__name__ + ": " + _t(exc)}
