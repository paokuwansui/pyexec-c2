from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import ExtendedKeyUsageOID
from cryptography.x509.oid import NameOID


def _local_addresses() -> list[str]:
    values = {"127.0.0.1", "::1"}
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))
            route_address = probe.getsockname()[0]
        finally:
            probe.close()
        if route_address:
            values.add(route_address)
    except OSError:
        pass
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


def cert_fingerprint(path: Path) -> str:
    cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def cert_public_key_pin(path: Path) -> str:
    """Return curl --pinnedpubkey SHA-256 SPKI value (base64, no prefix)."""
    cert = x509.load_pem_x509_certificate(Path(path).read_bytes())
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")


def generate_self_signed(config_dir: Path, common_name: str = "localhost") -> dict:
    config_dir = Path(config_dir)
    config_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    # A dedicated local CA signs the server leaf. The leaf has CA:false and
    # serverAuth EKU; clients trust config/ca.crt and verify hostname + pin.
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "PyExec2 Local CA"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PyExec2 Local"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True,
            crl_sign=True, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name or "localhost"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PyExec2 Local"),
    ])
    san = []
    seen = set()

    def add_san(value: str) -> None:
        text = str(value or "").strip()
        if not text or text in seen:
            return
        seen.add(text)
        try:
            san.append(x509.IPAddress(ipaddress.ip_address(text)))
        except ValueError:
            if re.fullmatch(r"[A-Za-z0-9._-]{1,253}", text):
                san.append(x509.DNSName(text))

    add_san("localhost")
    add_san(socket.gethostname() or "localhost")
    add_san(common_name or "localhost")
    for value in _local_addresses():
        add_san(value)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=True,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False,
        ), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_key_path = config_dir / "ca.key"
    ca_cert_path = config_dir / "ca.crt"
    key_path = config_dir / "server.key"
    cert_path = config_dir / "server.crt"
    ca_key_path.write_bytes(ca_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    for path in (ca_key_path, ca_cert_path, key_path, cert_path):
        path.chmod(0o600)
    return {
        "cert": str(cert_path),
        "key": str(key_path),
        "ca_cert": str(ca_cert_path),
        "ca_key": str(ca_key_path),
        "fingerprint_sha256": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
        "ca_fingerprint_sha256": hashlib.sha256(ca_cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
        "san": [str(item.value) if hasattr(item, "value") else str(item) for item in san],
        "expires_at": cert.not_valid_after_utc.isoformat(),
    }
