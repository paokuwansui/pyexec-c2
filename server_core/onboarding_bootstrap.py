BOOTSTRAP_SOURCE = r'''
import base64
import hashlib
import json
import os
import random
import secrets
import socket
import ssl
import struct
import sys
import time
import urllib.request
import zlib

CONFIG = __ONBOARD_CONFIG__
_prime = int(CONFIG["dh_prime"])
_private = secrets.randbelow(_prime - 3) + 2
_client_pub = str(pow(int(CONFIG.get("dh_generator", 2)), _private, _prime))
_shared = pow(int(CONFIG["dh_server_pub"]), _private, _prime)
_key = hashlib.sha256(
    str(_shared).encode("ascii") + b"reg-kx-v1" + str(CONFIG.get("key_id") or CONFIG["deployment_id"]).encode("utf-8")
).digest()

UDP_MAX_DATAGRAM = 1200
UDP_CHUNK_BYTES = 700


_ONBOARD_TRANSPORTS = {}


def _transport_request(outer):
    protocol = str(CONFIG.get("protocol", "tcp")).lower()
    transport = _ONBOARD_TRANSPORTS.get(protocol)
    if not callable(transport):
        raise RuntimeError(f"onboarding transport for protocol {protocol!r} is not injected")
    return transport(outer)


def _send(kind, payload):
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    sealed = seal(_key, raw, b"reg-in")
    lookup_key = "one_time_id" if CONFIG.get("one_time_id") else "deployment_id"
    outer = {
        "kind": kind,
        lookup_key: CONFIG[lookup_key],
        "client_pub": _client_pub,
        "data": base64.b64encode(sealed).decode("ascii"),
    }
    if payload.get("registration_id"):
        outer["registration_id"] = payload["registration_id"]
    response = _transport_request(outer)
    raw_response = open_seal(_key, base64.b64decode(response["data"]), b"reg-out")
    return json.loads(raw_response.decode("utf-8"))


def _run_stage2(source):
    exec(compile(source, "<bootstrap-stage2>", "exec"), {"__name__": "__main__", "__file__": "<bootstrap-stage2>"})


def main():
    registration = {
        "kind": "register",
        "mode": CONFIG.get("mode", "registration"),
        "beacon_id": CONFIG.get("beacon_id", ""),
        "client_pub": _client_pub,
        "sent_at": time.time(),
        "nonce": secrets.token_hex(16),
    }
    if CONFIG.get("one_time_id"):
        registration["one_time_id"] = CONFIG["one_time_id"]
        registration["one_time_token"] = CONFIG.get("one_time_token", "")
    else:
        registration["deployment_id"] = CONFIG["deployment_id"]
        registration["deployment_token"] = CONFIG.get("deployment_token", "")
    response = _send("onboard_register", registration)
    if response.get("phase") != "verify":
        print("registration rejected: " + json.dumps(response, ensure_ascii=False), file=sys.stderr)
        return

    scope = {"__name__": "__bootstrap_verify__"}
    exec(compile(response["code"], "<bootstrap-verify>", "exec"), scope)
    probe_results = scope["__run_validation_probes"]()
    registration_id = response["registration_id"]
    response = _send("onboard_verify", {
        "registration_id": registration_id,
        "probe_results": probe_results,
    })
    if response.get("phase") != "registered":
        print("verification rejected: " + json.dumps(response, ensure_ascii=False), file=sys.stderr)
        return

    beacon_id = response["beacon_id"]
    instance_token = response["instance_token"]
    response = _send("onboard_online", {
        "registration_id": registration_id,
        "beacon_id": beacon_id,
        "instance_token": instance_token,
    })
    if response.get("phase") != "online" or not response.get("stage2"):
        print("online rejected: " + json.dumps(response, ensure_ascii=False), file=sys.stderr)
        return
    _run_stage2(str(response["stage2"]))

# __ONBOARD_TRANSPORT_CODE__

if __name__ == "__main__":
    main()
'''
