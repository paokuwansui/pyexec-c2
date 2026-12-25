import asyncio
import base64
import hashlib
import json
import re
import struct
import time

PLUGIN = {
    "name": "DNS 监听器",
    "protocol": "dns",
    "default_port": 5353,
    "supports_payload": True,
    "description": "Base32 TXT DNS transport with query fragmentation and TXT response chunks",
}

DEFAULT_DOMAIN = "c2.local"
DNS_MAX_QNAME = 255
DNS_MAX_ASSEMBLIES = 128
DNS_MAX_ASSEMBLIES_PER_SOURCE = 8
DNS_MAX_RESPONSE_CACHE = 128
DNS_ASSEMBLY_TTL = 30.0
DNS_RESPONSE_CHUNK_CHARS = 180
DNS_MAX_RESPONSE_CHUNKS = 512
MSGID_RE = re.compile(r"^[0-9a-f]{8,32}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{16}$")


def _parse_question(data):
    if len(data) < 12:
        raise ValueError("short dns")
    qid = data[:2]
    offset = 12
    labels = []
    while offset < len(data):
        length = data[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(data):
            raise ValueError("invalid dns label")
        labels.append(data[offset:offset + length].decode("ascii", "ignore"))
        offset += length
    if offset - 12 > DNS_MAX_QNAME or offset + 4 > len(data):
        raise ValueError("missing qtype")
    qtype, qclass = struct.unpack(">HH", data[offset:offset + 4])
    return qid, labels, qtype, qclass, offset + 4


def _question_wire(labels):
    question = b"".join(bytes([len(part)]) + part.encode("ascii", "ignore") for part in labels) + b"\x00"
    return question + struct.pack(">HH", 16, 1)


def _txt_rdata(text):
    raw = str(text).encode("ascii", "ignore")
    return bytes([len(raw)]) + raw


def _txt_response_one(qid, labels, answer_text):
    raw = str(answer_text).encode("ascii", "ignore")
    if len(raw) > 255:
        raise ValueError("TXT response string too long")
    question = _question_wire(labels)
    header = qid + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 0, len(raw) + 1) + bytes([len(raw)]) + raw
    return header + question + answer


def _txt_response(qid, labels, answer_text):
    chunks = [answer_text[i:i + 180] for i in range(0, len(answer_text), 180)] or [""]
    question = _question_wire(labels)
    header = qid + struct.pack(">HHHHH", 0x8180, 1, len(chunks), 0, 0)
    answers = b""
    for chunk in chunks:
        raw = chunk.encode("ascii")
        answers += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 0, len(raw) + 1) + bytes([len(raw)]) + raw
    return header + question + answers


class DnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, runtime, listener):
        self.runtime = runtime
        self.listener = listener
        self.transport = None
        self.assemblies = {}
        self.responses = {}
        options = listener.get("options") or {}
        domain = str(options.get("dns_domain") or listener.get("dns_domain") or DEFAULT_DOMAIN).strip().strip(".").lower()
        self.domain_labels = [part for part in domain.split(".") if part]

    def connection_made(self, transport):
        self.transport = transport

    def _cleanup(self):
        now = time.time()
        for store in (self.assemblies, self.responses):
            for key, item in list(store.items()):
                if now - float(item.get("at", 0)) > DNS_ASSEMBLY_TTL:
                    store.pop(key, None)
        while len(self.responses) > DNS_MAX_RESPONSE_CACHE:
            oldest = min(self.responses.items(), key=lambda pair: pair[1].get("at", 0))[0]
            self.responses.pop(oldest, None)

    def _request_fragment_reply(self, body, addr):
        if len(body) < 6:
            return None
        msgid, total_text, index_text, digest = body[1], body[2], body[3], body[4]
        if not MSGID_RE.fullmatch(msgid) or not DIGEST_RE.fullmatch(digest):
            return None
        if not total_text.isdigit() or not index_text.isdigit():
            return None
        total, index = int(total_text), int(index_text)
        if total < 1 or total > 512 or index < 0 or index >= total:
            return None
        encoded = "".join(body[5:])
        if not encoded or len(encoded) > 500:
            return None
        try:
            chunk = base64.b32decode(encoded.upper() + "=" * ((-len(encoded)) % 8))
        except Exception:
            return None
        if len(chunk) > 255:
            return None
        key = (str(addr[0]), msgid)
        cached = self.responses.get(key)
        if cached:
            chunks = cached.get("chunks") or []
            if chunks:
                return f"R:{len(chunks)}:0:{chunks[0]}"
            return "E:missing"
        state = self.assemblies.get(key)
        if state is None:
            source_count = sum(1 for item_key in self.assemblies if item_key[0] == str(addr[0]))
            if source_count >= DNS_MAX_ASSEMBLIES_PER_SOURCE or len(self.assemblies) >= DNS_MAX_ASSEMBLIES:
                return "E:busy"
            state = {"total": total, "digest": digest, "chunks": {}, "at": time.time()}
            self.assemblies[key] = state
        if state["total"] != total or state["digest"] != digest:
            return None
        state["chunks"][index] = chunk
        state["at"] = time.time()
        if len(state["chunks"]) < total:
            return f"A:{index}:{total}"
        raw = b"".join(state["chunks"][i] for i in range(total))
        self.assemblies.pop(key, None)
        if hashlib.sha256(raw).hexdigest()[:16] != digest:
            return "E:digest"
        try:
            request = json.loads(raw.decode("utf-8"))
            request["_client_ip"] = str(addr[0])
            response = self.runtime.transport_poll(request)
        except Exception:
            return "E:rejected"
        encoded_answer = base64.b32encode(json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")
        chunks = [encoded_answer[i:i + DNS_RESPONSE_CHUNK_CHARS] for i in range(0, len(encoded_answer), DNS_RESPONSE_CHUNK_CHARS)]
        if not chunks or len(chunks) > DNS_MAX_RESPONSE_CHUNKS:
            return "E:response_too_large"
        self.responses[key] = {"chunks": chunks, "at": time.time()}
        return f"R:{len(chunks)}:0:{chunks[0]}"

    def _response_chunk_reply(self, body, addr):
        if len(body) < 3 or not MSGID_RE.fullmatch(body[1]) or not body[2].isdigit():
            return None
        msgid, index = body[1], int(body[2])
        cached = self.responses.get((str(addr[0]), msgid))
        if not cached:
            return "E:missing"
        chunks = cached.get("chunks") or []
        if index < 0 or index >= len(chunks):
            return "E:index"
        return f"R:{len(chunks)}:{index}:{chunks[index]}"

    def process_query(self, data, addr) -> bytes | None:
        try:
            qid, raw_labels, qtype, qclass, _ = _parse_question(data)
            if qtype not in (16, 255):
                return None
            labels = [str(part).lower() for part in raw_labels]
            if not self.domain_labels or len(labels) <= len(self.domain_labels):
                return None
            if labels[-len(self.domain_labels):] != self.domain_labels:
                return None
            body = labels[:-len(self.domain_labels)]
            if not body:
                return None
            self._cleanup()
            if body[0] == "d1":
                text = self._request_fragment_reply(body, addr)
                return _txt_response_one(qid, raw_labels, text) if text else None
            if body[0] == "r1":
                text = self._response_chunk_reply(body, addr)
                return _txt_response_one(qid, raw_labels, text) if text else None
            # Legacy single-query format: only index 0 was ever supported.
            if len(body) < 3:
                return None
            total = int(body[0])
            index = int(body[1])
            if index != 0 or total < 1:
                return None
            encoded = "".join(body[2:])
            raw = base64.b32decode(encoded.upper() + "=" * (-len(encoded) % 8))
            request = json.loads(raw.decode("utf-8"))
            request["_client_ip"] = str(addr[0])
            response = self.runtime.transport_poll(request)
            answer = base64.b32encode(json.dumps(response).encode("utf-8")).decode().rstrip("=")
            return _txt_response(qid, raw_labels, answer)
        except Exception:
            return None

    def datagram_received(self, data, addr):
        packet = self.process_query(data, addr)
        if packet:
            try:
                self.transport.sendto(packet, addr)
            except Exception:
                return

class _DnsHandle:
    def __init__(self, udp_transport, tcp_server):
        self.udp_transport = udp_transport
        self.tcp_server = tcp_server

    def close(self):
        try:
            if self.udp_transport is not None:
                self.udp_transport.close()
        except Exception:
            pass
        try:
            if self.tcp_server is not None:
                self.tcp_server.close()
        except Exception:
            pass

    async def aclose(self):
        self.close()
        try:
            if self.tcp_server is not None:
                await self.tcp_server.wait_closed()
        except Exception:
            pass


async def _handle_tcp(protocol, reader, writer):
    try:
        peer = writer.get_extra_info("peername") or ("", 0)
        while True:
            header = await asyncio.wait_for(reader.readexactly(2), timeout=10.0)
            length = struct.unpack(">H", header)[0]
            if length <= 0 or length > 4096:
                return
            data = await asyncio.wait_for(reader.readexactly(length), timeout=10.0)
            packet = protocol.process_query(data, peer)
            if not packet:
                return
            writer.write(struct.pack(">H", len(packet)) + packet)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass


async def start(runtime, listener):
    loop = asyncio.get_running_loop()
    host = str(listener.get("host", "0.0.0.0"))
    port = int(listener["port"])
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: DnsProtocol(runtime, listener),
        local_addr=(host, port),
    )
    try:
        tcp_server = await asyncio.start_server(lambda reader, writer: _handle_tcp(protocol, reader, writer), host, port)
    except Exception:
        transport.close()
        raise
    listener["runtime"] = {"kind": "dns", "port": port}
    return _DnsHandle(transport, tcp_server)


async def stop(handle):
    if handle:
        if hasattr(handle, "aclose"):
            await handle.aclose()
        else:
            handle.close()
