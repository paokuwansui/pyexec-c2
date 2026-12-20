import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

PLUGIN = {
    "name": "Windows 端口扫描",
    "commands": ["wnmap"],
    "platform": "windows",
    "risk": "R2",
    "description": "Python concurrent TCP port scanner",
    "write_disk": False,
}


MAX_SCAN_PORTS = 4096


def parse_ports(value):
    if isinstance(value, list):
        raw = [int(x) for x in value]
        if len(raw) > MAX_SCAN_PORTS:
            raise ValueError(f"port list exceeds {MAX_SCAN_PORTS}")
        ports = [p for p in raw if 1 <= p <= 65535]
        return sorted(set(ports))
    text = str(value or "1-1024")
    ports = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start, end = int(start_text), int(end_text)
            if start < 1 or end > 65535 or end < start:
                raise ValueError("port range must be within 1..65535")
            if len(ports) + (end - start + 1) > MAX_SCAN_PORTS:
                raise ValueError(f"port list exceeds {MAX_SCAN_PORTS}")
            ports.extend(range(start, end + 1))
        else:
            port = int(part)
            if not 1 <= port <= 65535:
                raise ValueError("port must be within 1..65535")
            ports.append(port)
        if len(ports) > MAX_SCAN_PORTS:
            raise ValueError(f"port list exceeds {MAX_SCAN_PORTS}")
    return sorted(set(ports))


def probe(host, port, timeout):
    started = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"port": port, "open": True, "elapsed": round(time.time() - started, 3)}
    except OSError:
        return {"port": port, "open": False, "elapsed": round(time.time() - started, 3)}


def run(runtime, args):
    host = str(args.get("host", ""))
    try:
        ports = parse_ports(args.get("ports", "1-1024"))
    except ValueError as exc:
        return {"error": str(exc)}
    timeout = float(args.get("timeout", 0.5))
    workers = max(1, min(int(args.get("workers", 100)), 500))
    open_ports = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe, host, port, timeout) for port in ports]
        for future in as_completed(futures):
            result = future.result()
            if result["open"]:
                open_ports.append(result)
    open_ports.sort(key=lambda item: item["port"])
    runtime.emit(f"{host} open ports: {[item['port'] for item in open_ports]}")
    return {"host": host, "scanned": len(ports), "open_ports": open_ports}
