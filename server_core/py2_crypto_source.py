"""Python 2.7-safe crypto template source.

Kept as a source string so the payload template composer can substitute it for
the modern crypto module when generating a Python 2 payload.  The code is also
valid Python 3 and produces byte-identical ChaCha20-Poly1305 output.
"""
PY2_CRYPTO_SOURCE = r'''import os
import struct
import sys
from hashlib import sha256

_MASK = 0xFFFFFFFF
_IS_PY2 = sys.version_info[0] < 3


def _ord(value):
    return value if isinstance(value, int) else ord(value)


def _iter_bytes(data):
    if isinstance(data, bytearray):
        data = bytes(data) if not _IS_PY2 else str(data)
    if not _IS_PY2 and isinstance(data, str):
        data = data.encode("latin1")
    for item in data:
        yield _ord(item)


def _bytes_from_ints(values):
    if _IS_PY2:
        return "".join(chr(int(value) & 255) for value in values)
    return bytes(int(value) & 255 for value in values)


def _as_bytes(value):
    if isinstance(value, bytearray):
        return _bytes_from_ints(value)
    if not _IS_PY2 and isinstance(value, str):
        return value.encode("latin1")
    return value


def _int_from_bytes(value, byteorder="big"):
    order = "big" if str(byteorder or "big").lower().startswith("big") else "little"
    result = 0
    if order == "big":
        for item in _iter_bytes(value):
            result = (result << 8) | item
    else:
        shift = 0
        for item in _iter_bytes(value):
            result |= item << shift
            shift += 8
    return result


def _int_to_bytes(value, length, byteorder="big"):
    number = int(value)
    length = int(length)
    order = "big" if str(byteorder or "big").lower().startswith("big") else "little"
    out = []
    for index in range(length):
        if order == "big":
            out.append((number >> (8 * (length - 1 - index))) & 255)
        else:
            out.append((number >> (8 * index)) & 255)
    return _bytes_from_ints(out)


def _rotl32(v, c):
    return ((v << c) & _MASK) | (v >> (32 - c))


def _quarter_round(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & _MASK
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 16)
    state[c] = (state[c] + state[d]) & _MASK
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 12)
    state[a] = (state[a] + state[b]) & _MASK
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 8)
    state[c] = (state[c] + state[d]) & _MASK
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 7)


def _chacha20_block(key, counter, nonce):
    key = _as_bytes(key)
    nonce = _as_bytes(nonce)
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("ChaCha20 requires a 32-byte key and 12-byte nonce")
    constants = b"expand 32-byte k"
    state = list(struct.unpack("<4I", constants))
    state.extend(struct.unpack("<8I", key))
    state.append(counter & _MASK)
    state.extend(struct.unpack("<3I", nonce))
    working = state[:]
    for _ in range(10):
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)
    out = [(working[i] + state[i]) & _MASK for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(data, key, nonce, counter=1):
    data = _as_bytes(data)
    result = bytearray()
    for offset in range(0, len(data), 64):
        block = _chacha20_block(key, counter + offset // 64, nonce)
        chunk = data[offset:offset + 64]
        for index in range(len(chunk)):
            result.append(_ord(chunk[index]) ^ _ord(block[index]))
    return _bytes_from_ints(result)


def _poly1305_mac(message, key):
    key = _as_bytes(key)
    message = _as_bytes(message)
    if len(key) != 32:
        raise ValueError("Poly1305 requires a 32-byte key")
    r = _int_from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = _int_from_bytes(key[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for offset in range(0, len(message), 16):
        chunk = message[offset:offset + 16]
        n = _int_from_bytes(chunk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    acc = (acc + s) & ((1 << 128) - 1)
    return _int_to_bytes(acc, 16, "little")


def _pad16(data):
    return b"\x00" * ((16 - len(data) % 16) % 16)


def derive_key(secret, salt=b"session"):
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    return sha256(salt + b":" + secret).digest()


def hmac_compare(a, b):
    a = _as_bytes(a)
    b = _as_bytes(b)
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(list(_iter_bytes(a)), list(_iter_bytes(b))):
        diff |= x ^ y
    return diff == 0


def seal(key, plaintext, aad=b""):
    key = _as_bytes(key)
    plaintext = _as_bytes(plaintext)
    aad = _as_bytes(aad)
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    nonce = os.urandom(12)
    poly_key = _chacha20_block(key, 0, nonce)[:32]
    ciphertext = chacha20_xor(plaintext, key, nonce, 1)
    mac_data = aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
    mac_data += struct.pack("<QQ", len(aad), len(ciphertext))
    tag = _poly1305_mac(mac_data, poly_key)
    return nonce + ciphertext + tag


def open_seal(key, sealed, aad=b""):
    key = _as_bytes(key)
    sealed = _as_bytes(sealed)
    aad = _as_bytes(aad)
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    if len(sealed) < 28:
        raise ValueError("sealed payload too short")
    nonce, ciphertext, tag = sealed[:12], sealed[12:-16], sealed[-16:]
    poly_key = _chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ciphertext + _pad16(ciphertext)
    mac_data += struct.pack("<QQ", len(aad), len(ciphertext))
    expected = _poly1305_mac(mac_data, poly_key)
    if not hmac_compare(expected, tag):
        raise ValueError("authentication failed")
    return chacha20_xor(ciphertext, key, nonce, 1)
'''
