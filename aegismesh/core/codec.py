"""Deterministic compact binary wire codec (AEGIS-BIN-V1) and air-gapped QR framing (AEGISQ1)."""

from __future__ import annotations

import base64
import hashlib
import math
import re
import struct
import zlib
from dataclasses import dataclass
from typing import Any

MAGIC = b"AB1\x00"
FLAG_RAW = 0x00
FLAG_ZLIB = 0x01

TAG_NONE = 0x00
TAG_FALSE = 0x01
TAG_TRUE = 0x02
TAG_UINT64 = 0x10
TAG_NINT64 = 0x11
TAG_BIGINT = 0x12
TAG_FLOAT64 = 0x20
TAG_BYTES = 0x30
TAG_STR = 0x31
TAG_LIST = 0x40
TAG_DICT = 0x50

DEFAULT_MAX_BYTES = 4 * 1024 * 1024  # 4 MiB
DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_ITEMS = 100_000
MAX_QR_CHUNKS = 255
QR_PREFIX = "AEGISQ1"
_FRAME_ID_RE = re.compile(r"^[0-9a-f]{8,16}$")


class CodecError(ValueError):
    """Base error for AEGIS-BIN-V1 encoding/decoding failures."""


class DepthLimitError(CodecError):
    """Raised when container nesting exceeds max_depth."""


class SizeLimitError(CodecError):
    """Raised when payload or decompression exceeds safety limits."""


class QRFramingError(CodecError):
    """Raised on malformed, conflicting, or incomplete QR chunk frames."""


def _encode_value(
    obj: Any,
    out: bytearray,
    depth: int,
    max_depth: int,
    state: list[int],
    max_items: int,
) -> None:
    if depth > max_depth:
        raise DepthLimitError(f"Nesting depth exceeds {max_depth}")
    state[0] += 1
    if state[0] > max_items:
        raise SizeLimitError(f"Item count exceeds {max_items}")

    if obj is None:
        out.append(TAG_NONE)
    elif isinstance(obj, bool):
        out.append(TAG_TRUE if obj else TAG_FALSE)
    elif isinstance(obj, int):
        if 0 <= obj <= 0xFFFFFFFFFFFFFFFF:
            out.append(TAG_UINT64)
            out.extend(struct.pack(">Q", obj))
        elif -0x10000000000000000 <= obj < 0:
            out.append(TAG_NINT64)
            out.extend(struct.pack(">Q", (-obj) - 1))
        else:
            sign = 0x01 if obj < 0 else 0x00
            mag = abs(obj)
            mag_bytes = mag.to_bytes((mag.bit_length() + 7) // 8, "big")
            out.append(TAG_BIGINT)
            out.extend(struct.pack(">IB", len(mag_bytes), sign))
            out.extend(mag_bytes)
    elif isinstance(obj, float):
        if not math.isfinite(obj):
            raise CodecError(f"Non-finite float not permitted: {obj!r}")
        if obj == 0.0:
            obj = 0.0
        out.append(TAG_FLOAT64)
        out.extend(struct.pack(">d", obj))
    elif isinstance(obj, (bytes, bytearray)):
        raw = bytes(obj)
        out.append(TAG_BYTES)
        out.extend(struct.pack(">I", len(raw)))
        out.extend(raw)
    elif isinstance(obj, str):
        raw = obj.encode("utf-8", errors="strict")
        out.append(TAG_STR)
        out.extend(struct.pack(">I", len(raw)))
        out.extend(raw)
    elif isinstance(obj, (list, tuple)):
        out.append(TAG_LIST)
        out.extend(struct.pack(">I", len(obj)))
        for item in obj:
            _encode_value(item, out, depth + 1, max_depth, state, max_items)
    elif isinstance(obj, dict):
        encoded_keys: list[tuple[bytes, Any]] = []
        seen: set[bytes] = set()
        for k, v in obj.items():
            if not isinstance(k, str):
                raise CodecError(f"Dict keys must be str, got {type(k).__name__}")
            kb = k.encode("utf-8", errors="strict")
            if kb in seen:
                raise CodecError(f"Duplicate dict key: {k!r}")
            seen.add(kb)
            encoded_keys.append((kb, v))
        encoded_keys.sort(key=lambda kv: kv[0])
        out.append(TAG_DICT)
        out.extend(struct.pack(">I", len(encoded_keys)))
        for kb, v in encoded_keys:
            out.extend(struct.pack(">I", len(kb)))
            out.extend(kb)
            _encode_value(v, out, depth + 1, max_depth, state, max_items)
    else:
        raise CodecError(f"Unsupported type: {type(obj).__name__}")


def encode_canonical(
    obj: Any,
    *,
    compress: bool = False,
    compression_threshold: int = 128,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_items: int = DEFAULT_MAX_ITEMS,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> bytes:
    """Encode a Python value into deterministic AEGIS-BIN-V1 bytes."""
    body = bytearray()
    _encode_value(obj, body, 0, max_depth, [0], max_items)
    if len(body) > max_bytes:
        raise SizeLimitError(f"Encoded body exceeds {max_bytes} bytes")
    raw_body = bytes(body)
    if compress and len(raw_body) >= compression_threshold:
        comp = zlib.compress(raw_body, level=9)
        if len(comp) + 4 < len(raw_body):
            return MAGIC + bytes([FLAG_ZLIB]) + struct.pack(">I", len(raw_body)) + comp
    return MAGIC + bytes([FLAG_RAW]) + raw_body


class _Reader:
    __slots__ = ("buf", "pos", "max_depth", "max_items", "items")

    def __init__(self, buf: bytes, max_depth: int, max_items: int) -> None:
        self.buf = buf
        self.pos = 0
        self.max_depth = max_depth
        self.max_items = max_items
        self.items = 0

    def remaining(self) -> int:
        return len(self.buf) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or n > self.remaining():
            raise CodecError(f"Unexpected EOF or oversized length prefix ({n} > {self.remaining()})")
        end = self.pos + n
        data = self.buf[self.pos : end]
        self.pos = end
        return data

    def take_u32(self) -> int:
        return int(struct.unpack(">I", self.take(4))[0])

    def read_value(self, depth: int) -> Any:
        if depth > self.max_depth:
            raise DepthLimitError(f"Nesting depth exceeds {self.max_depth}")
        self.items += 1
        if self.items > self.max_items:
            raise SizeLimitError(f"Item count exceeds {self.max_items}")

        tag = self.take(1)[0]
        if tag == TAG_NONE:
            return None
        if tag == TAG_FALSE:
            return False
        if tag == TAG_TRUE:
            return True
        if tag == TAG_UINT64:
            return int(struct.unpack(">Q", self.take(8))[0])
        if tag == TAG_NINT64:
            return -(int(struct.unpack(">Q", self.take(8))[0]) + 1)
        if tag == TAG_BIGINT:
            length, sign = struct.unpack(">IB", self.take(5))
            if length == 0 or sign not in (0x00, 0x01) or length > self.remaining():
                raise CodecError("Invalid bigint header or length")
            mag_bytes = self.take(length)
            if mag_bytes[0] == 0:
                raise CodecError("Non-canonical bigint leading zero")
            mag = int.from_bytes(mag_bytes, "big")
            if mag < 0x10000000000000000 and sign == 0x00:
                raise CodecError("Non-canonical bigint (fits uint64)")
            if mag <= 0x10000000000000000 and sign == 0x01:
                raise CodecError("Non-canonical bigint (fits nint64)")
            return -mag if sign == 0x01 else mag
        if tag == TAG_FLOAT64:
            raw = self.take(8)
            val = float(struct.unpack(">d", raw)[0])
            if not math.isfinite(val):
                raise CodecError("Non-finite float in wire payload")
            if val == 0.0 and raw != b"\x00" * 8:
                raise CodecError("Non-canonical -0.0 float")
            return val
        if tag == TAG_BYTES:
            length = self.take_u32()
            if length > self.remaining():
                raise SizeLimitError(f"Declared bytes length {length} exceeds remaining {self.remaining()}")
            return self.take(length)
        if tag == TAG_STR:
            length = self.take_u32()
            if length > self.remaining():
                raise SizeLimitError(f"Declared str length {length} exceeds remaining {self.remaining()}")
            raw = self.take(length)
            try:
                return raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise CodecError("Invalid UTF-8 string") from exc
        if tag == TAG_LIST:
            count = self.take_u32()
            if count > self.remaining() or count > self.max_items:
                raise SizeLimitError(f"List count {count} exceeds bounds")
            return [self.read_value(depth + 1) for _ in range(count)]
        if tag == TAG_DICT:
            count = self.take_u32()
            if count > self.remaining() or count > self.max_items:
                raise SizeLimitError(f"Dict count {count} exceeds bounds")
            out: dict[str, Any] = {}
            prev_key: bytes | None = None
            for _ in range(count):
                klen = self.take_u32()
                if klen > self.remaining():
                    raise SizeLimitError("Declared key length exceeds remaining bytes")
                kb = self.take(klen)
                if prev_key is not None:
                    if kb == prev_key:
                        raise CodecError("Duplicate dict key in wire payload")
                    if kb < prev_key:
                        raise CodecError("Non-canonical dict key order")
                prev_key = kb
                try:
                    k = kb.decode("utf-8", errors="strict")
                except UnicodeDecodeError as exc:
                    raise CodecError("Invalid UTF-8 dict key") from exc
                out[k] = self.read_value(depth + 1)
            return out
        raise CodecError(f"Unknown type tag: 0x{tag:02x}")


def decode_canonical(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_items: int = DEFAULT_MAX_ITEMS,
) -> Any:
    """Decode and strictly validate AEGIS-BIN-V1 bytes."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 5 or data[:4] != MAGIC:
        raise CodecError("Invalid AEGIS-BIN-V1 magic header")
    flags = data[4]
    if flags == FLAG_RAW:
        body = bytes(data[5:])
        if len(body) > max_bytes:
            raise SizeLimitError(f"Payload exceeds {max_bytes} bytes")
    elif flags == FLAG_ZLIB:
        if len(data) < 9:
            raise CodecError("Truncated compressed header")
        expected_len = int(struct.unpack(">I", data[5:9])[0])
        if expected_len > max_bytes:
            raise SizeLimitError(f"Declared uncompressed size {expected_len} exceeds {max_bytes}")
        decomp = zlib.decompressobj(wbits=15)
        try:
            body = decomp.decompress(data[9:], max_length=max_bytes + 1)
            tail = decomp.flush()
        except zlib.error as exc:
            raise CodecError("Corrupt zlib stream") from exc
        if len(body) + len(tail) != expected_len or not decomp.eof or decomp.unused_data:
            raise SizeLimitError("Decompressed size mismatch or trailing zlib data")
        body += tail
    else:
        raise CodecError(f"Unsupported flags byte: 0x{flags:02x}")

    reader = _Reader(body, max_depth, max_items)
    value = reader.read_value(0)
    if reader.pos != len(body):
        raise CodecError("Trailing bytes after decoded root value")
    return value


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode_strict(text: str) -> bytes:
    if not text or "=" in text:
        raise QRFramingError("Invalid unpadded base64url chunk")
    padded = text + ("=" * (-len(text) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise QRFramingError("Base64url decode failed") from exc
    if _b64url_encode(raw) != text:
        raise QRFramingError("Non-canonical base64url encoding")
    return raw


@dataclass(frozen=True)
class QRChunk:
    frame_id: str
    index: int
    total: int
    payload: bytes

    def to_text(self) -> str:
        return f"{QR_PREFIX}|{self.frame_id}|{self.index}/{self.total}|{_b64url_encode(self.payload)}"


def split_qr_chunks(
    payload: bytes,
    max_chunk_bytes: int = 180,
    frame_id: str | None = None,
) -> list[str]:
    """Split binary payload into AEGISQ1|<id>|<idx>/<total>|<b64url> frames."""
    if max_chunk_bytes < 1:
        raise QRFramingError("max_chunk_bytes must be >= 1")
    if not payload:
        raise QRFramingError("Cannot chunk empty payload")
    fid = frame_id or hashlib.sha256(payload).hexdigest()[:12]
    if not _FRAME_ID_RE.match(fid):
        raise QRFramingError("frame_id must be 8-16 lowercase hex chars")
    parts = [payload[i : i + max_chunk_bytes] for i in range(0, len(payload), max_chunk_bytes)]
    total = len(parts)
    if total > MAX_QR_CHUNKS:
        raise QRFramingError(f"Chunk count {total} exceeds maximum {MAX_QR_CHUNKS}")
    return [QRChunk(fid, idx, total, part).to_text() for idx, part in enumerate(parts, start=1)]


def parse_qr_chunk(text: str) -> QRChunk:
    """Parse and validate a single AEGISQ1 QR chunk string."""
    fields = text.strip().split("|")
    if len(fields) != 4 or fields[0] != QR_PREFIX:
        raise QRFramingError("Invalid AEGISQ1 frame header")
    fid, frac, b64 = fields[1], fields[2], fields[3]
    if not _FRAME_ID_RE.match(fid):
        raise QRFramingError("Invalid frame_id")
    if "/" not in frac:
        raise QRFramingError("Invalid index/total field")
    idx_s, total_s = frac.split("/", 1)
    if not (idx_s.isdigit() and total_s.isdigit()):
        raise QRFramingError("Non-numeric chunk index or total")
    idx, total = int(idx_s), int(total_s)
    if not (1 <= total <= MAX_QR_CHUNKS and 1 <= idx <= total):
        raise QRFramingError("Chunk index/total out of bounds")
    return QRChunk(fid, idx, total, _b64url_decode_strict(b64))


class QRChunkAssembler:
    """Stateful air-gapped QR frame reassembler rejecting conflicts."""

    def __init__(
        self,
        expected_frame_id: str | None = None,
        max_total_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self._frame_id: str | None = expected_frame_id
        self._total: int | None = None
        self._max_total_bytes = max_total_bytes
        self._chunks: dict[int, bytes] = {}
        self._byte_count = 0

    def add(self, text: str) -> bytes | None:
        """Add a QR chunk string; returns reassembled bytes once complete."""
        chunk = parse_qr_chunk(text)
        if self._frame_id is None:
            self._frame_id = chunk.frame_id
        elif chunk.frame_id != self._frame_id:
            raise QRFramingError("Mismatched frame_id")
        if self._total is None:
            self._total = chunk.total
        elif chunk.total != self._total:
            raise QRFramingError("Mismatched total chunk count")
        existing = self._chunks.get(chunk.index)
        if existing is not None:
            if existing != chunk.payload:
                raise QRFramingError(f"Conflicting duplicate for chunk {chunk.index}")
            return self.result()
        if self._byte_count + len(chunk.payload) > self._max_total_bytes:
            raise SizeLimitError("Assembled QR payload exceeds limit")
        self._chunks[chunk.index] = chunk.payload
        self._byte_count += len(chunk.payload)
        return self.result()

    def result(self) -> bytes | None:
        if self._total is None or len(self._chunks) != self._total:
            return None
        return b"".join(self._chunks[i] for i in range(1, self._total + 1))

    @property
    def missing_indices(self) -> list[int]:
        if self._total is None:
            return []
        return [i for i in range(1, self._total + 1) if i not in self._chunks]
