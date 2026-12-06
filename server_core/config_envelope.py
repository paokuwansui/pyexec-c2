from __future__ import annotations

import base64
import json
import secrets

from .crypto import seal


def new_config_key() -> bytes:
    return secrets.token_bytes(32)


def split_key(key: bytes, parts: int = 3) -> tuple[str, ...]:
    if len(key) != 32:
        raise ValueError("config key must be 32 bytes")
    shards = [secrets.token_bytes(32) for _ in range(max(2, parts) - 1)]
    tail = bytearray(key)
    for shard in shards:
        for index, value in enumerate(shard):
            tail[index] ^= value
    shards.append(bytes(tail))
    return tuple(base64.b64encode(item).decode("ascii") for item in shards)


def pack_config(config: dict, key: bytes, aad: bytes = b"cfg-v1") -> str:
    raw = json.dumps(config, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(seal(key, raw, aad)).decode("ascii")


def packed_init(blob: str, shards: tuple[str, ...] | list[str], aad: bytes = b"cfg-v1") -> str:
    shard_source = ", ".join(repr(str(item)) for item in shards)
    return f'CONFIG = _EncryptedConfig({blob!r}, ({shard_source},), {aad!r})'
