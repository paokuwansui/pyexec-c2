import asyncio
import json
import urllib.parse

PLUGIN = {
    "name": "HTTP 监听器",
    "protocol": "http",
    "default_port": 9002,
    "supports_payload": True,
    "description": "Minimal HTTP/1.1 encrypted transport",
}


async def _read_request(reader):
    data = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
    head, body = data.split(b"\r\n\r\n", 1)
    lines = head.decode("latin1").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) != 3:
        raise ValueError("malformed request line")
    method, path, _ = parts
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    length = int(headers.get("content-length", "0"))
    if length < 0 or length > 64 * 1024 * 1024:
        raise ValueError("request body too large")
    if len(body) > length:
        body = body[:length]
    if len(body) < length:
        remaining = length - len(body)
        try:
            # readexactly raises immediately on premature EOF; a raw
            # StreamReader.read() would busy-spin and starve the event loop.
            body += await asyncio.wait_for(reader.readexactly(remaining), timeout=30)
        except asyncio.IncompleteReadError as exc:
            raise ValueError("premature EOF in request body") from exc
    return method, path, headers, body


async def _empty_401(writer):
    writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    await writer.drain()


async def handle_client(runtime, listener, reader, writer):
    try:
        try:
            method, path, headers, body = await _read_request(reader)
        except Exception:
            await _empty_401(writer)
            return
        parsed = urllib.parse.urlsplit(path)
        if method != "POST" or parsed.path not in {"/poll", "/"}:
            # Wrong protocol/method/path does not disclose listener behavior.
            await _empty_401(writer)
            return
        client_ip = ""
        peer = writer.get_extra_info("peername")
        if isinstance(peer, (tuple, list)) and peer:
            client_ip = str(peer[0])
        try:
            request = json.loads(body.decode("utf-8"))
            if not isinstance(request, dict):
                await _empty_401(writer)
                return
            request["_client_ip"] = client_ip
            response = runtime.transport_poll(request)
        except Exception:
            # Invalid/absent encrypted payload token: identical empty 401.
            await _empty_401(writer)
            return
        if not isinstance(response, dict) or not response.get("data"):
            await _empty_401(writer)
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
            await _empty_401(writer)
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
