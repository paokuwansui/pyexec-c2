import binascii
import fcntl
import os
import socket
import struct

PLUGIN = {
    "name": "Linux 网卡信息",
    "commands": ["lnetif"],
    "platform": "linux",
    "risk": "R0",
    "description": "Read Linux network interfaces, MAC, IPv4/IPv6, gateways, DNS, MTU and traffic stats",
    "write_disk": False,
}

SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B


def _read(path, default=""):
    try:
        with open(path, "r") as handle:
            return handle.read().strip()
    except Exception:
        return default


def _read_int(path, default=0):
    try:
        value = _read(path, "")
        return int(value) if value != "" else default
    except Exception:
        return default


def _ipv6_text(raw):
    try:
        values = list(bytearray(raw))
    except Exception:
        return ""
    if len(values) < 16:
        return ""
    groups = [(values[pos] << 8) | values[pos + 1] for pos in range(0, 16, 2)]
    best_start = -1
    best_len = 0
    cur_start = -1
    cur_len = 0
    for index, value in enumerate(groups):
        if value == 0:
            if cur_start < 0:
                cur_start = index
                cur_len = 1
            else:
                cur_len += 1
            if cur_len > best_len:
                best_start = cur_start
                best_len = cur_len
        else:
            cur_start = -1
            cur_len = 0
    if best_len < 2:
        return ":".join("%x" % value for value in groups)
    left = ":".join("%x" % value for value in groups[:best_start])
    right = ":".join("%x" % value for value in groups[best_start + best_len:])
    if not left and not right:
        return "::"
    if not left:
        return "::" + right
    if not right:
        return left + "::"
    return left + "::" + right


def _ipv6_addresses():
    result = {}
    for line in _read("/proc/net/if_inet6", "").splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        try:
            raw = binascii.unhexlify(parts[0])
            prefix = int(parts[2], 16)
        except Exception:
            continue
        address = _ipv6_text(raw)
        if not address:
            continue
        result.setdefault(parts[5], []).append("%s/%d" % (address, prefix))
    return result


def _ipv4_ioctl(sock, name, request):
    try:
        packed = struct.pack("256s", name.encode("utf-8")[:15])
        result = fcntl.ioctl(sock.fileno(), request, packed)
        return socket.inet_ntoa(result[20:24])
    except Exception:
        return ""


def _netmask_prefix(mask):
    try:
        return bin(struct.unpack("!I", socket.inet_aton(mask))[0]).count("1")
    except Exception:
        return 0


def _routes():
    by_interface = {}
    all_gateways = []
    lines = _read("/proc/net/route", "").splitlines()
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < 8 or parts[1] != "00000000":
            continue
        try:
            gateway_value = int(parts[2], 16)
        except Exception:
            continue
        if not gateway_value:
            continue
        gateway = socket.inet_ntoa(struct.pack("<I", gateway_value))
        by_interface.setdefault(parts[0], [])
        if gateway not in by_interface[parts[0]]:
            by_interface[parts[0]].append(gateway)
        if gateway not in all_gateways:
            all_gateways.append(gateway)
    return by_interface, all_gateways


def _dns_servers():
    servers = []
    for line in _read("/etc/resolv.conf", "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver" and parts[1] not in servers:
            servers.append(parts[1])
    return servers


def _interface_names():
    try:
        names = os.listdir("/sys/class/net")
    except Exception:
        names = []
        for line in _read("/proc/net/dev", "").splitlines()[2:]:
            if ":" in line:
                name = line.split(":", 1)[0].strip()
                if name and name not in names:
                    names.append(name)
    return names


def run(runtime, args):
    if not os.path.isdir("/sys/class/net") and not os.path.exists("/proc/net/dev"):
        return {"interfaces": [], "error": "network interface information unavailable"}
    ipv6_map = _ipv6_addresses()
    route_map, all_gateways = _routes()
    dns = _dns_servers()
    indexed = []
    for name in _interface_names():
        indexed.append((_read_int("/sys/class/net/%s/ifindex" % name, 0), name))
    indexed.sort()
    rows = []
    lines = ["Network Interfaces: %d" % len(indexed)]
    sock = None
    try:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        except Exception:
            sock = None
        for index, name in indexed:
            base = "/sys/class/net/%s" % name
            state = (_read(base + "/operstate", "unknown") or "unknown").upper()
            mac = _read(base + "/address", "").lower() or "-"
            mtu = _read_int(base + "/mtu", 0)
            speed_value = _read(base + "/speed", "")
            speed_mbps = None
            try:
                parsed_speed = int(speed_value)
                if parsed_speed > 0:
                    speed_mbps = parsed_speed
            except Exception:
                speed_mbps = None
            ipv4 = ""
            if sock is not None:
                address = _ipv4_ioctl(sock, name, SIOCGIFADDR)
                netmask = _ipv4_ioctl(sock, name, SIOCGIFNETMASK)
                if address:
                    ipv4 = "%s/%d" % (address, _netmask_prefix(netmask))
            ipv6 = ipv6_map.get(name, [])
            gateways = route_map.get(name, [])
            rx_bytes = _read_int(base + "/statistics/rx_bytes", 0)
            tx_bytes = _read_int(base + "/statistics/tx_bytes", 0)
            rx_packets = _read_int(base + "/statistics/rx_packets", 0)
            tx_packets = _read_int(base + "/statistics/tx_packets", 0)
            row = {
                "name": name,
                "index": index,
                "state": state,
                "mac": mac,
                "mtu": mtu,
                "speed_mbps": speed_mbps,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "gateways": gateways,
                "rx_bytes": rx_bytes,
                "tx_bytes": tx_bytes,
                "rx_packets": rx_packets,
                "tx_packets": tx_packets,
            }
            rows.append(row)
            lines.append("")
            lines.append("Interface: %s" % name)
            lines.append("  Index: %d" % index)
            lines.append("  State: %s" % state)
            lines.append("  MAC: %s" % mac)
            lines.append("  MTU: %d" % mtu)
            lines.append("  Speed: %s" % (("%d Mbps" % speed_mbps) if speed_mbps else "-"))
            lines.append("  IPv4: %s" % (ipv4 or "-"))
            if ipv6:
                for item in ipv6:
                    lines.append("  IPv6: %s" % item)
            else:
                lines.append("  IPv6: -")
            lines.append("  Gateway: %s" % (", ".join(gateways) if gateways else "-"))
            lines.append("  RX: %d bytes / %d packets" % (rx_bytes, rx_packets))
            lines.append("  TX: %d bytes / %d packets" % (tx_bytes, tx_packets))
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass
    lines.append("")
    lines.append("DNS: %s" % (", ".join(dns) if dns else "-"))
    lines.append("Default Gateways: %s" % (", ".join(all_gateways) if all_gateways else "-"))
    runtime.emit("\n".join(lines))
    return {"interfaces": rows, "dns": dns, "default_gateways": all_gateways}
