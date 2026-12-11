import asyncio
import json
import urllib.parse

PLUGIN = {
    "name": "HTTP Listener",
    "protocol": "http",
    "default_port": 9002,
    "supports_payload": True,
    "description": "Minimal HTTP/1.1 encrypted transport",
}


async def _read_request(reader):
    data = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
    head, body = data.split(b"\r\n\r\n", 1)
    lines = head.decode("latin1").split("\r\n")
    method, path, _ = lines[0].split(" ", 2)
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    if length < 0 or length > 64 * 1024 * 1024:
        raise ValueError("request body too large")
    while len(body) < length:
        body += await asyncio.wait_for(reader.read(length - len(body)), timeout=30)
    return method, path, headers, body


async def handle_client(runtime, listener, reader, writer):
    try:
        method, path, headers, body = await _read_request(reader)
        parsed = urllib.parse.urlsplit(path)
        client_ip = ""
        peer = writer.get_extra_info("peername")
        if isinstance(peer, (tuple, list)) and peer:
            client_ip = str(peer[0])
        if method == "POST" and parsed.path in {"/poll", "/"}:
            request = json.loads(body.decode("utf-8"))
            request["_client_ip"] = client_ip
            response = runtime.transport_poll(request)
        else:
            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return
        if not response.get("data"):
            writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            return
        payload = json.dumps(response).encode("utf-8")
        writer.write(
            b"HTTP/1.1 200 OK\r\n"
            + b"Content-Type: application/json\r\n"
            + f"Content-Length: {len(payload)}\r\n".encode()
            + b"Connection: close\r\n\r\n"
            + payload
        )
        await writer.drain()
    except Exception:
        try:
            writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except Exception:
            pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def start(runtime, listener):
    server = await asyncio.start_server(
        lambda r, w: handle_client(runtime, listener, r, w),
        listener.get("host", "0.0.0.0"),
        int(listener["port"]),
    )
    listener["runtime"] = {"kind": "http", "port": listener["port"]}
    return server


async def stop(handle):
    if handle:
        handle.close()
        await handle.wait_closed()
