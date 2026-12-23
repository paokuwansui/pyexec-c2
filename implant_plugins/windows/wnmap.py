import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

PLUGIN = {
    "name": "Windows 端口扫描",
    "commands": ["wnmap"],
    "platform": "windows",
    "risk": "R2",
    "description": "Python concurrent TCP port scanner with host/port list and range parsing",
    "write_disk": False,
}

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 389, 443, 445,
    465, 587, 636, 873, 993, 995, 1080, 1433, 1521, 1723, 1883, 2049,
    2181, 2375, 2376, 3000, 3306, 3389, 3690, 4369, 5000, 5432, 5672,
    5900, 5984, 6379, 7001, 7002, 8000, 8008, 8009, 8080, 8081, 8161,
    8443, 8500, 8888, 9000, 9090, 9092, 9200, 9418, 11211, 27017,
]

MAX_SCAN_HOSTS = 65536


def _normalize_text(value):
    text = str(value if value is not None else "")
    for old, new in (
        ("\uff0c", ","), ("\uff1b", ","), (";", ","), ("\uff1a", "-"),
        ("\uff5e", "-"), ("~", "-"), ("\u2013", "-"), ("\u2014", "-"),
        ("\uff0d", "-"), ("\u81f3", "-"),
    ):
        text = text.replace(old, new)
    return text.strip()


def _strip_quotes(text):
    text = str(text or "").strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"', "`"):
        return text[1:-1].strip()
    return text


def _ports_input_empty(value):
    if isinstance(value, (list, tuple, set)):
        return not any(str(item).strip() for item in value)
    return not _strip_quotes(_normalize_text(value))


def parse_ports(value):
    if isinstance(value, (list, tuple, set)):
        text = ",".join(str(item).strip() for item in value if str(item).strip())
    else:
        text = _strip_quotes(_normalize_text(value))
    if not text:
        return list(COMMON_PORTS)
    ports = set()
    for raw_part in text.split(","):
        part = _strip_quotes(raw_part).strip()
        if not part:
            continue
        if "-" in part:
            pieces = part.split("-")
            if len(pieces) != 2:
                raise ValueError("invalid port range: %s" % part)
            left = pieces[0].strip()
            right = pieces[1].strip()
            if not left.isdigit() or not right.isdigit():
                raise ValueError("invalid port range: %s" % part)
            start, end = int(left), int(right)
            if start < 1 or end > 65535 or start > end:
                raise ValueError("port range must be within 1..65535")
            ports.update(range(start, end + 1))
        else:
            if not part.isdigit():
                raise ValueError("invalid port: %s" % part)
            port = int(part)
            if not 1 <= port <= 65535:
                raise ValueError("port must be within 1..65535")
            ports.add(port)
    if not ports:
        return list(COMMON_PORTS)
    return sorted(ports)


def _ipv4_int(text):
    parts = _strip_quotes(str(text)).split(".")
    if len(parts) != 4 or any(not part.isdigit() for part in parts):
        raise ValueError("invalid IPv4 address: %s" % text)
    numbers = [int(part) for part in parts]
    if any(number < 0 or number > 255 for number in numbers):
        raise ValueError("invalid IPv4 address: %s" % text)
    return (numbers[0] << 24) | (numbers[1] << 16) | (numbers[2] << 8) | numbers[3]


def _int_ipv4(value):
    return ".".join(str((value >> shift) & 255) for shift in (24, 16, 8, 0))


def _looks_ipv4(text):
    try:
        _ipv4_int(text)
        return True
    except ValueError:
        return False


def _expand_ipv4_token(token):
    labels = token.split(".")
    if len(labels) == 3 and "-" in labels[2]:
        # Convenience shorthand: 192.168.100-200 -> 192.168.100.1 .. 192.168.100.200
        if not labels[0].isdigit() or not labels[1].isdigit():
            return None
        first, second = int(labels[0]), int(labels[1])
        if not (0 <= first <= 255 and 0 <= second <= 255):
            raise ValueError("invalid IPv4 range: %s" % token)
        pieces = labels[2].split("-")
        if len(pieces) != 2 or not pieces[0].isdigit() or not pieces[1].isdigit():
            raise ValueError("invalid IPv4 range: %s" % token)
        third, end = int(pieces[0]), int(pieces[1])
        if not (0 <= third <= 255 and 1 <= end <= 255):
            raise ValueError("invalid IPv4 range: %s" % token)
        return ["%d.%d.%d.%d" % (first, second, third, host) for host in range(1, end + 1)]
    if len(labels) != 4:
        return None
    options = []
    for label in labels:
        if "-" in label:
            pieces = label.split("-")
            if len(pieces) != 2 or not pieces[0].strip().isdigit() or not pieces[1].strip().isdigit():
                raise ValueError("invalid IPv4 range: %s" % token)
            start, end = int(pieces[0]), int(pieces[1])
            if start < 0 or end > 255 or start > end:
                raise ValueError("invalid IPv4 address octet range: %s" % token)
            options.append(list(range(start, end + 1)))
        else:
            if not label.isdigit():
                return None
            value = int(label)
            if value < 0 or value > 255:
                raise ValueError("invalid IPv4 address: %s" % token)
            options.append([value])
    hosts = []
    for first in options[0]:
        for second in options[1]:
            for third in options[2]:
                for fourth in options[3]:
                    hosts.append("%d.%d.%d.%d" % (first, second, third, fourth))
    return hosts


def _expand_host_token(token):
    token = _strip_quotes(token)
    if not token:
        return []
    if token.count("-") == 1 and token.count(".") == 6:
        left, right = token.split("-", 1)
        if left.count(".") == 3 and right.count(".") == 3:
            start = _ipv4_int(left)
            end = _ipv4_int(right)
            if start > end:
                raise ValueError("IPv4 range start must not exceed end")
            count = end - start + 1
            if count > MAX_SCAN_HOSTS:
                raise ValueError("host range exceeds %d addresses" % MAX_SCAN_HOSTS)
            return [_int_ipv4(value) for value in range(start, end + 1)]
    expanded = _expand_ipv4_token(token)
    if expanded is not None:
        if len(expanded) > MAX_SCAN_HOSTS:
            raise ValueError("host range exceeds %d addresses" % MAX_SCAN_HOSTS)
        return expanded
    return [token]


def parse_hosts(value):
    if isinstance(value, (list, tuple, set)):
        text = ",".join(str(item).strip() for item in value if str(item).strip())
    else:
        text = _strip_quotes(_normalize_text(value))
    text = "".join(text.split())
    if not text:
        raise ValueError("host is required")
    hosts = []
    seen = set()
    last_prefix = ""
    for raw_part in text.split(","):
        token = _strip_quotes(raw_part)
        if not token:
            continue
        if token.isdigit() and last_prefix:
            octet = int(token)
            if octet < 0 or octet > 255:
                raise ValueError("invalid IPv4 octet: %s" % token)
            expanded = ["%s.%d" % (last_prefix, octet)]
        else:
            expanded = _expand_host_token(token)
        for host in expanded:
            if host not in seen:
                seen.add(host)
                hosts.append(host)
        if expanded and all(_looks_ipv4(host) for host in expanded):
            last_prefix = ".".join(expanded[0].split(".")[:3])
        elif not token.isdigit() or not last_prefix:
            last_prefix = ""
    if not hosts:
        raise ValueError("host is required")
    if len(hosts) > MAX_SCAN_HOSTS:
        raise ValueError("host count exceeds %d" % MAX_SCAN_HOSTS)
    return hosts


def resolve_host(host):
    try:
        infos = socket.getaddrinfo(host, None, 0, socket.SOCK_STREAM)
    except OSError:
        return None
    for info in infos:
        if info[0] == socket.AF_INET:
            return info[4][0]
    return infos[0][4][0] if infos else None


def probe(host, port, timeout):
    started = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"port": port, "open": True, "elapsed": round(time.time() - started, 3)}
    except OSError:
        return {"port": port, "open": False, "elapsed": round(time.time() - started, 3)}


def run(runtime, args):
    args = args or {}
    host_input = str(args.get("host", "") or "")
    used_common = _ports_input_empty(args.get("ports"))
    try:
        hosts = parse_hosts(host_input)
        ports = parse_ports(args.get("ports"))
    except (TypeError, ValueError) as exc:
        return {"error": str(exc)}
    try:
        timeout = float(args.get("timeout", 0.5) or 0.5)
    except (TypeError, ValueError):
        timeout = 0.5
    if timeout <= 0:
        timeout = 0.5
    try:
        workers = int(args.get("workers", 100) or 100)
    except (TypeError, ValueError):
        workers = 100
    workers = max(1, min(workers, 500))
    results = []
    chunk_size = max(workers * 8, 64)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for host in hosts:
            connect_host = resolve_host(host)
            if not connect_host:
                results.append({"host": host, "scanned": 0, "open_ports": [], "error": "host resolution failed"})
                continue
            open_ports = []
            for offset in range(0, len(ports), chunk_size):
                chunk = ports[offset:offset + chunk_size]
                futures = [pool.submit(probe, connect_host, port, timeout) for port in chunk]
                for future in as_completed(futures):
                    result = future.result()
                    if result["open"]:
                        open_ports.append(result)
            open_ports.sort(key=lambda item: item["port"])
            results.append({"host": host, "scanned": len(ports), "open_ports": open_ports})
    if len(results) == 1:
        only = results[0]
        if only.get("error"):
            runtime.emit("%s: %s" % (only["host"], only["error"]))
        else:
            runtime.emit("%s open ports: %s" % (only["host"], [item["port"] for item in only["open_ports"]]))
        output = {
            "host": only["host"],
            "hosts": hosts,
            "scanned": len(ports),
            "open_ports": only.get("open_ports", []),
            "results": results,
            "used_common_ports": used_common,
        }
        if only.get("error"):
            output["error"] = only["error"]
        return output
    flat_open = []
    for item in results:
        for port_info in item.get("open_ports", []):
            entry = dict(port_info)
            entry["host"] = item["host"]
            flat_open.append(entry)
    lines = ["scanned %d host(s) x %d port(s)" % (len(results), len(ports))]
    errors = []
    for item in results:
        if item.get("error"):
            errors.append("%s: %s" % (item["host"], item.get("error")))
        elif item.get("open_ports"):
            lines.append("%s open ports: %s" % (item["host"], [entry["port"] for entry in item["open_ports"]]))
    if len(lines) == 1 and not errors:
        lines.append("no open ports")
    lines.extend(errors)
    runtime.emit("\n".join(lines))
    return {
        "host": host_input,
        "hosts": hosts,
        "scanned": len(ports),
        "total_scans": len(results) * len(ports),
        "open_ports": flat_open,
        "results": results,
        "used_common_ports": used_common,
    }
