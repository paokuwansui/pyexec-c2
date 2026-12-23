RUNTIME_CONFIG_SOURCE = '''
class _EncryptedConfig:
    __slots__ = ("_blob", "_key", "_aad")

    def __init__(self, blob, shards=None, aad=b"cfg-v1", key=None):
        self._blob = str(blob)
        self._aad = bytes(aad)
        if key is not None:
            self._key = bytes(key)
        else:
            parts = [base64.b64decode(item) for item in (shards or [])]
            if len(parts) < 2 or any(len(item) != 32 for item in parts):
                raise ValueError("invalid config key material")
            key_bytes = bytearray(parts[0])
            for part in parts[1:]:
                for index, value in enumerate(part):
                    if not isinstance(value, int):
                        value = ord(value)
                    key_bytes[index] ^= value
            self._key = bytes(key_bytes)

    def _load(self):
        raw = open_seal(self._key, base64.b64decode(self._blob), self._aad)
        return json.loads(raw.decode("utf-8"))

    def get(self, name, default=None):
        return self._load().get(name, default)

    def __getitem__(self, name):
        return self._load()[name]

    def __setitem__(self, name, value):
        values = self._load()
        values[name] = value
        raw = json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._blob = base64.b64encode(seal(self._key, raw, self._aad)).decode("ascii")

    def __contains__(self, name):
        return name in self._load()
'''
