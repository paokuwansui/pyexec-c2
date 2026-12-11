from __future__ import annotations

import hashlib
import ipaddress
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def _local_addresses() -> list[str]:
    values = {"127.0.0.1", "::1"}
    try:
        for item in socket.getaddrinfo(socket.gethostname(), None):
            address = str(item[4][0]).split("%", 1)[0]
            if address:
                values.add(address)
    except OSError:
        pass
    try:
        address = socket.gethostbyname(socket.gethostname())
        if address:
            values.add(address)
    except OSError:
        pass
    return sorted(values)


def generate_self_signed(config_dir: Path, common_name: str = "localhost") -> dict:
    config_dir = Path(config_dir)
    config_dir.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name or "localhost"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PyExec2 Local"),
    ])
    san = [x509.DNSName("localhost"), x509.DNSName(socket.gethostname() or "localhost")]
    for value in _local_addresses():
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(value)))
        except ValueError:
            continue
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_path = config_dir / "server.key"
    cert_path = config_dir / "server.crt"
    key_path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.chmod(0o600)
    cert_path.chmod(0o600)
    return {
        "cert": str(cert_path),
        "key": str(key_path),
        "fingerprint_sha256": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
        "san": [str(item.value) if hasattr(item, "value") else str(item) for item in san],
        "expires_at": cert.not_valid_after_utc.isoformat(),
    }
