from __future__ import annotations

import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from server_core.app import create_app
from server_core.config import Settings
from server_core.runtime import ServerRuntime

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def temp_runtime(tmp_path: Path):
    workdir = tmp_path / "work"
    workdir.mkdir()
    for name in ("implant_plugins", "server_plugins", "transport_plugins"):
        shutil.copytree(ROOT / name, workdir / name)
    (workdir / "config").mkdir()
    cert_path = workdir / "config" / "server.crt"
    key_path = workdir / "config" / "server.key"
    source_cert = ROOT / "config" / "server.crt"
    source_key = ROOT / "config" / "server.key"
    if source_cert.exists() and source_key.exists():
        shutil.copy2(source_cert, cert_path)
        shutil.copy2(source_key, key_path)
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc) - timedelta(minutes=1))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=1))
            .sign(key, hashes.SHA256())
        )
        key_path.write_bytes(key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    settings = Settings(
        workdir=workdir,
        data_dir=workdir / "data",
        runtime_dir=workdir / "runtime",
        logs_dir=workdir / "logs",
        config_dir=workdir / "config",
        token_file=workdir / "data" / "server_token.txt",
        host="127.0.0.1",
        port=18081,
        token="test-token",
        ai_token="test-ai-token",
        ai_approval_token="test-ai-approval-token",
    )
    runtime = ServerRuntime(settings)
    # Tests exercise payload/file URL generation without binding a real
    # background listener. Production uses DataPlaneManager.start().
    class _ReadyServer:
        started = True
        should_exit = False
    class _ReadyThread:
        @staticmethod
        def is_alive():
            return True
        @staticmethod
        def join(timeout=None):
            return None
    runtime.data_plane._status = "listening"
    runtime.data_plane._server = _ReadyServer()
    runtime.data_plane._thread = _ReadyThread()
    runtime.data_plane._config["enabled"] = True
    return runtime


@pytest.fixture()
def client(temp_runtime):
    app = create_app(temp_runtime)
    with TestClient(app, client=("127.0.0.1", 50000)) as test_client:
        yield test_client
