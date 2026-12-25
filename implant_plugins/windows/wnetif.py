import ctypes
import socket
import struct
import sys
from ctypes import wintypes

PLUGIN = {
    "name": "Windows 网卡信息",
    "commands": ["wnetif"],
    "platform": "windows",
    "risk": "R0",
    "description": "Windows GetAdaptersAddresses network adapter list with IPv4/IPv6, gateway, DNS, MAC and status",
    "write_disk": False,
}

iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)

AF_UNSPEC = 0
AF_INET = 2
AF_INET6 = 23
GAA_FLAG_SKIP_ANYCAST = 0x0002
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_INCLUDE_PREFIX = 0x0010
ERROR_BUFFER_OVERFLOW = 111

IFTYPE_NAMES = {
    1: "Other",
    6: "Ethernet",
    9: "TokenRing",
    23: "PPP",
    24: "Loopback",
    37: "ATM",
    53: "ProprietaryVirtual",
    71: "IEEE80211",
    131: "Tunnel",
    144: "IEEE1394",
}
OPER_STATUS_NAMES = {
    1: "Up",
    2: "Down",
    3: "Testing",
    4: "Unknown",
    5: "Dormant",
    6: "NotPresent",
    7: "LowerLayerDown",
}


class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("lpSockaddr", ctypes.c_void_p),
        ("iSockaddrLength", ctypes.c_int),
    ]


class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("IfIndex", wintypes.DWORD),
        ("Next", ctypes.c_void_p),
        ("AdapterName", ctypes.c_char_p),
        ("FirstUnicastAddress", ctypes.c_void_p),
        ("FirstAnycastAddress", ctypes.c_void_p),
        ("FirstMulticastAddress", ctypes.c_void_p),
        ("FirstDnsServerAddress", ctypes.c_void_p),
        ("DnsSuffix", ctypes.c_wchar_p),
        ("Description", ctypes.c_wchar_p),
        ("FriendlyName", ctypes.c_wchar_p),
        ("PhysicalAddress", ctypes.c_ubyte * 8),
        ("PhysicalAddressLength", wintypes.ULONG),
        ("Flags", wintypes.ULONG),
        ("Mtu", wintypes.ULONG),
        ("IfType", wintypes.ULONG),
        ("OperStatus", wintypes.ULONG),
    ]


class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("Flags", wintypes.DWORD),
        ("Next", ctypes.c_void_p),
        ("Address", SOCKET_ADDRESS),
        ("PrefixOrigin", ctypes.c_int),
        ("SuffixOrigin", ctypes.c_int),
        ("DadState", ctypes.c_int),
        ("ValidLifetime", wintypes.ULONG),
        ("PreferredLifetime", wintypes.ULONG),
        ("LeaseLifetime", wintypes.ULONG),
        ("OnLinkPrefixLength", ctypes.c_ubyte),
    ]


class IP_ADAPTER_DNS_SERVER_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.ULONG),
        ("Flags", wintypes.DWORD),
        ("Next", ctypes.c_void_p),
        ("Address", SOCKET_ADDRESS),
    ]


class MIB_IPFORWARDROW(ctypes.Structure):
    _fields_ = [
        ("dwForwardDest", wintypes.DWORD),
        ("dwForwardMask", wintypes.DWORD),
        ("dwForwardPolicy", wintypes.DWORD),
        ("dwForwardNextHop", wintypes.DWORD),
        ("dwForwardIfIndex", wintypes.DWORD),
        ("dwForwardType", wintypes.DWORD),
        ("dwForwardProto", wintypes.DWORD),
        ("dwForwardAge", wintypes.DWORD),
        ("dwForwardNextHopAS", wintypes.DWORD),
        ("dwForwardMetric1", wintypes.DWORD),
        ("dwForwardMetric2", wintypes.DWORD),
        ("dwForwardMetric3", wintypes.DWORD),
        ("dwForwardMetric4", wintypes.DWORD),
        ("dwForwardMetric5", wintypes.DWORD),
    ]


def _text(value):
    if value is None:
        return ""
    try:
        if isinstance(value, bytes):
            return value.decode("utf-8", "replace")
        if sys.version_info[0] < 3:
            uni = type(u"")
            if isinstance(value, uni):
                return value
            if isinstance(value, str):
                return value.decode("utf-8", "replace")
        return str(value)
    except Exception:
        try:
            return type(u"")(value)
        except Exception:
            return ""


def _byte_values(raw):
    if isinstance(raw, (bytes, bytearray)):
        try:
            return list(bytearray(raw))
        except Exception:
            pass
    result = []
    for item in raw:
        if isinstance(item, bytes):
            result.append(item[0] if item else 0)
        elif isinstance(item, str):
            result.append(ord(item))
        else:
            result.append(int(item))
    return result


def _ipv6_text(raw):
    values = _byte_values(raw)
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


def _sockaddr_text(pointer, length):
    if not pointer or not length:
        return ""
    try:
        raw = ctypes.string_at(pointer, int(length))
    except Exception:
        return ""
    if len(raw) < 2:
        return ""
    family = struct.unpack("<H", raw[:2])[0]
    if family == AF_INET and len(raw) >= 8:
        try:
            return socket.inet_ntoa(raw[4:8])
        except Exception:
            return ""
    if family == AF_INET6 and len(raw) >= 24:
        address = _ipv6_text(raw[8:24])
        if not address:
            return ""
        if len(raw) >= 28:
            scope = struct.unpack("<I", raw[24:28])[0]
            if scope:
                return "%s%%%d" % (address, scope)
        return address
    return ""


def _unicast_addresses(pointer):
    items = []
    current = pointer
    seen = 0
    while current and seen < 1024:
        seen += 1
        try:
            node = ctypes.cast(current, ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)).contents
        except Exception:
            break
        text = _sockaddr_text(node.Address.lpSockaddr, node.Address.iSockaddrLength)
        if text:
            prefix = int(node.OnLinkPrefixLength)
            display = ("%s/%d" % (text, prefix)) if 0 <= prefix <= 128 else text
            items.append({
                "family": "ipv6" if ":" in text else "ipv4",
                "address": text,
                "prefix": prefix,
                "display": display,
            })
        current = node.Next
    return items


def _dns_addresses(pointer):
    items = []
    current = pointer
    seen = 0
    while current and seen < 1024:
        seen += 1
        try:
            node = ctypes.cast(current, ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS)).contents
        except Exception:
            break
        text = _sockaddr_text(node.Address.lpSockaddr, node.Address.iSockaddrLength)
        if text and text not in items:
            items.append(text)
        current = node.Next
    return items


def _default_gateways():
    by_index = {}
    all_gateways = []
    size = wintypes.ULONG(0)
    try:
        iphlpapi.GetIpForwardTable(None, ctypes.byref(size), False)
    except Exception:
        return by_index, all_gateways
    if not size.value:
        return by_index, all_gateways
    buf = ctypes.create_string_buffer(size.value)
    try:
        status = iphlpapi.GetIpForwardTable(ctypes.cast(buf, ctypes.c_void_p), ctypes.byref(size), False)
    except Exception:
        return by_index, all_gateways
    if status != 0:
        return by_index, all_gateways
    try:
        count = int(ctypes.cast(buf, ctypes.POINTER(wintypes.DWORD)).contents.value)
    except Exception:
        return by_index, all_gateways
    row_size = ctypes.sizeof(MIB_IPFORWARDROW)
    offset = ctypes.sizeof(wintypes.DWORD)
    raw = buf.raw
    for index in range(min(count, 4096)):
        start = offset + index * row_size
        if start + row_size > len(raw):
            break
        try:
            row = MIB_IPFORWARDROW.from_buffer_copy(raw[start:start + row_size])
        except Exception:
            continue
        if row.dwForwardDest != 0 or row.dwForwardMask != 0 or not row.dwForwardNextHop:
            continue
        try:
            gateway = socket.inet_ntoa(struct.pack("<I", row.dwForwardNextHop))
        except Exception:
            continue
        key = int(row.dwForwardIfIndex)
        by_index.setdefault(key, [])
        if gateway not in by_index[key]:
            by_index[key].append(gateway)
        if gateway not in all_gateways:
            all_gateways.append(gateway)
    return by_index, all_gateways


def run(runtime, args):
    try:
        iphlpapi.GetAdaptersAddresses.argtypes = [
            wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG),
        ]
        iphlpapi.GetAdaptersAddresses.restype = wintypes.ULONG
        iphlpapi.GetIpForwardTable.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL,
        ]
        iphlpapi.GetIpForwardTable.restype = wintypes.ULONG
    except Exception as exc:
        return {"adapters": [], "error": "WinAPI init failed: " + str(exc)}
    flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_PREFIX
    size = wintypes.ULONG(0)
    try:
        status = iphlpapi.GetAdaptersAddresses(AF_UNSPEC, flags, None, None, ctypes.byref(size))
    except Exception as exc:
        return {"adapters": [], "error": "GetAdaptersAddresses failed: " + str(exc)}
    if status not in (0, ERROR_BUFFER_OVERFLOW):
        return {"adapters": [], "error": "GetAdaptersAddresses size query failed: %d" % status}
    if not size.value:
        return {"adapters": [], "dns": [], "default_gateways": []}
    buf = ctypes.create_string_buffer(size.value)
    try:
        status = iphlpapi.GetAdaptersAddresses(
            AF_UNSPEC, flags, None, ctypes.cast(buf, ctypes.c_void_p), ctypes.byref(size)
        )
    except Exception as exc:
        return {"adapters": [], "error": "GetAdaptersAddresses failed: " + str(exc)}
    if status != 0:
        return {"adapters": [], "error": "GetAdaptersAddresses failed: %d" % status}
    gateway_map, all_gateways = _default_gateways()
    rows = []
    all_dns = []
    current = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
    seen = 0
    while current and seen < 512:
        seen += 1
        try:
            entry = current.contents
            if_index = int(entry.IfIndex)
            friendly = _text(entry.FriendlyName).strip()
            description = _text(entry.Description).strip()
            guid = _text(entry.AdapterName).strip()
            mac_values = _byte_values(entry.PhysicalAddress[:int(entry.PhysicalAddressLength)])
            mac = "-".join("%02X" % value for value in mac_values) if mac_values else "-"
            unicast = _unicast_addresses(entry.FirstUnicastAddress)
            dns_list = _dns_addresses(entry.FirstDnsServerAddress)
            for server in dns_list:
                if server not in all_dns:
                    all_dns.append(server)
            ipv4 = [item["display"] for item in unicast if item["family"] == "ipv4"]
            ipv6 = [item["display"] for item in unicast if item["family"] == "ipv6"]
            if_type = int(entry.IfType)
            oper_status = int(entry.OperStatus)
            row = {
                "name": friendly or description or ("Adapter %d" % if_index),
                "description": description,
                "guid": guid,
                "if_index": if_index,
                "status": OPER_STATUS_NAMES.get(oper_status, "Status %d" % oper_status),
                "status_code": oper_status,
                "type": IFTYPE_NAMES.get(if_type, "Type %d" % if_type),
                "type_code": if_type,
                "mtu": int(entry.Mtu),
                "mac": mac,
                "ipv4": ipv4,
                "ipv6": ipv6,
                "unicast": unicast,
                "gateways": gateway_map.get(if_index, []),
                "dns": dns_list,
            }
            rows.append(row)
            next_pointer = entry.Next
        except Exception:
            break
        current = ctypes.cast(next_pointer, ctypes.POINTER(IP_ADAPTER_ADDRESSES)) if next_pointer else None
    if not rows:
        return {"adapters": [], "error": "no network adapters found"}
    lines = ["Network Adapters: %d" % len(rows)]
    for row in rows:
        lines.append("")
        lines.append("Adapter: %s" % row["name"])
        lines.append("  Description: %s" % (row["description"] or "-"))
        lines.append("  GUID: %s" % (row["guid"] or "-"))
        lines.append("  IfIndex: %d" % row["if_index"])
        lines.append("  Status: %s" % row["status"])
        lines.append("  Type: %s" % row["type"])
        lines.append("  MTU: %d" % row["mtu"])
        lines.append("  MAC: %s" % row["mac"])
        if row["ipv4"]:
            for item in row["ipv4"]:
                lines.append("  IPv4: %s" % item)
        else:
            lines.append("  IPv4: -")
        if row["ipv6"]:
            for item in row["ipv6"]:
                lines.append("  IPv6: %s" % item)
        else:
            lines.append("  IPv6: -")
        lines.append("  Gateway: %s" % (", ".join(row["gateways"]) if row["gateways"] else "-"))
        lines.append("  DNS: %s" % (", ".join(row["dns"]) if row["dns"] else "-"))
    lines.append("")
    lines.append("Default Gateways: %s" % (", ".join(all_gateways) if all_gateways else "-"))
    runtime.emit("\n".join(lines))
    return {"adapters": rows, "dns": all_dns, "default_gateways": all_gateways}
