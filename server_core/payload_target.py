"""Callback target parsing for payload generation.

Supports the historical host-only form plus host:port, [IPv6]:port and full
callback URLs such as http://192.168.1.10:8080.  A callback URL scheme may
override the transport protocol used by the generated Beacon.
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse

CALLBACK_PROTOCOLS = ("tcp", "udp", "http", "https", "dns")
_SCHEME_DEFAULT_PORTS = {"http": 80, "https": 443}
_HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


class PayloadTargetError(ValueError):
    pass


def _validate_port(value, label="port") -> int:
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise PayloadTargetError(f"{label} must be an integer") from exc
    if port < 1 or port > 65535:
        raise PayloadTargetError(f"{label} must be between 1 and 65535")
    return port


def _validate_host(host: str) -> str:
    value = str(host or "").strip()
    if not value:
        raise PayloadTargetError("callback host is empty")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        pass
    if ":" in value:
        raise PayloadTargetError("IPv6 callback addresses with a port must use [address]:port")
    if not _HOST_RE.fullmatch(value) or ".." in value:
        raise PayloadTargetError("callback host must be an IP address or domain name")
    return value


def format_target(host: str, port: int) -> str:
    host = str(host or "")
    if ":" in host and not host.startswith("["):
        host = "[" + host + "]"
    return f"{host}:{int(port)}" if host and port else host


def parse_callback_target(
    raw_host: str = "",
    raw_port=None,
    *,
    default_protocol: str = "tcp",
    default_port: int = 0,
) -> dict:
    """Parse an optional callback host/IP/URL plus optional port override.

    Returns ``{"protocol", "host", "port", "path", "explicit_host",
    "explicit_port", "target"}``.  Empty input keeps the listener defaults.
    """
    protocol = str(default_protocol or "tcp").lower()
    if protocol not in CALLBACK_PROTOCOLS:
        raise PayloadTargetError("unsupported listener protocol")
    try:
        default_port_value = int(default_port or 0)
    except (TypeError, ValueError):
        default_port_value = 0
    raw = str(raw_host or "").strip()
    explicit_port = None
    if raw_port not in (None, ""):
        explicit_port = _validate_port(raw_port, "callback port")
    parsed_url = None
    parsed_host = ""
    parsed_port = None
    parsed_protocol = protocol
    path = ""
    if raw:
        if "://" in raw:
            parsed_url = urllib.parse.urlsplit(raw)
            scheme = str(parsed_url.scheme or "").lower()
            if scheme not in CALLBACK_PROTOCOLS:
                raise PayloadTargetError(
                    "callback URL scheme must be one of: " + ", ".join(CALLBACK_PROTOCOLS)
                )
            parsed_protocol = scheme
            if not parsed_url.hostname:
                raise PayloadTargetError("callback URL is missing a host")
            parsed_host = _validate_host(parsed_url.hostname)
            try:
                parsed_port = parsed_url.port
            except ValueError as exc:
                raise PayloadTargetError("callback URL port is invalid") from exc
            path = str(parsed_url.path or "")
            if path and not path.startswith("/"):
                raise PayloadTargetError("callback URL path must start with /")
        else:
            if raw.startswith("["):
                match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::([0-9]{1,5}))?", raw)
                if not match:
                    raise PayloadTargetError("invalid bracketed IPv6 callback target")
                parsed_host = _validate_host(match.group(1))
                if match.group(2):
                    parsed_port = _validate_port(match.group(2), "callback port")
            elif raw.count(":") == 1:
                host_part, port_part = raw.rsplit(":", 1)
                if port_part and not port_part.isdigit():
                    raise PayloadTargetError("callback target port must be numeric")
                parsed_host = _validate_host(host_part)
                if port_part:
                    parsed_port = _validate_port(port_part, "callback port")
            else:
                parsed_host = _validate_host(raw)
    if explicit_port is not None:
        if parsed_port is not None and parsed_port != explicit_port:
            raise PayloadTargetError("callback target contains two different ports")
        parsed_port = explicit_port
    if parsed_host:
        if parsed_port is None:
            if parsed_protocol in _SCHEME_DEFAULT_PORTS:
                parsed_port = _SCHEME_DEFAULT_PORTS[parsed_protocol]
            elif raw and "://" in raw:
                parsed_port = default_port_value
            else:
                parsed_port = default_port_value
        if not parsed_port:
            raise PayloadTargetError("callback port is required")
        port = _validate_port(parsed_port, "callback port")
    else:
        port = explicit_port if explicit_port is not None else default_port_value
        if port:
            port = _validate_port(port, "callback port")
    return {
        "protocol": parsed_protocol,
        "host": parsed_host,
        "port": int(port or 0),
        "path": path,
        "explicit_host": bool(parsed_host),
        "explicit_port": bool(parsed_port is not None or explicit_port is not None or bool(raw and parsed_host)),
        "target": format_target(parsed_host, int(port or 0)) if parsed_host and port else "",
    }


def validate_public_url(value: str) -> str:
    public_base = str(value or "").strip().rstrip("/")
    parsed = urllib.parse.urlsplit(public_base)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or not re.fullmatch(
            r"https?://[A-Za-z0-9._:\[\]-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~%/-]*)?",
            public_base,
        )
    ):
        raise PayloadTargetError("public_url must be a safe http/https URL")
    try:
        port = parsed.port
    except ValueError as exc:
        raise PayloadTargetError("public_url port is invalid") from exc
    if port is not None and (port < 1 or port > 65535):
        raise PayloadTargetError("public_url port must be between 1 and 65535")
    return public_base
