#!/usr/bin/env python3
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from server_core.tls_manager import generate_self_signed

if __name__ == "__main__":
    result = generate_self_signed(ROOT / "config", "localhost")
    print("HTTPS certificate generated")
    print(f"ca:   {result['ca_cert']}")
    print(f"cert: {result['cert']}")
    print(f"key:  {result['key']}")
    print(f"leaf sha256: {result['fingerprint_sha256']}")
    print(f"ca sha256:   {result['ca_fingerprint_sha256']}")
