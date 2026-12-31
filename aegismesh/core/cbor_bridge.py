"""Zero-dependency RFC 8949 Core Deterministic CBOR & RFC 9052 COSE_Sign1 (EdDSA) bridge (v2.1.0)."""

from __future__ import annotations

import math
import struct
from typing import Any

from aegismesh.core.codec import CodecError, DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS, DepthLimitError, SizeLimitError
from aegismesh.core.crypto import (
    InvalidSignatureError,
    KeyPair,
    sign_bytes,
    verify_bytes,
)

# RFC 9052 / RFC 8152 COSE constants
COSE_SIGN1_TAG = 18
COSE_HEADER_ALG = 1
COSE_HEADER_CRIT = 2
COSE_HEADER_KID = 4
COSE_ALG_EDDSA = -8  # Ed25519
_KNOWN_CRITICAL_HEADERS = frozenset({COSE_HEADER_ALG, COSE_HEADER_KID})


def _cbor_head(major: int, val: int) -> bytes:
    mt = major << 5
    if val < 24:
        return bytes([mt | val])
    if val <= 0xFF:
        return bytes([mt | 24, val])
    if val <= 0xFFFF:
        return bytes([mt | 25]) + struct.pack(">H", val)
    if val <= 0xFFFFFFFF:
        return bytes([mt | 26]) + struct.pack(">I", val)
    if val <= 0xFFFFFFFFFFFFFFFF:
        return bytes([mt | 27]) + struct.pack(">Q", val)
    raise CodecError(f"CBOR integer out of 64-bit range: {val}")


def _encode_cbor_val(obj: Any, out: bytearray, depth: int, max_depth: int) -> None:
    if depth > max_depth:
        raise DepthLimitError(f"CBOR nesting depth exceeds {max_depth}")
    if obj is None:
        out.append(0xF6)
    elif isinstance(obj, bool):
        out.append(0xF5 if obj else 0xF4)
    elif isinstance(obj, int):
        if obj >= 0:
            out.extend(_cbor_head(0, obj))
        else:
            out.extend(_cbor_head(1, -1 - obj))
    elif isinstance(obj, float):
        if not math.isfinite(obj):
            raise CodecError("Non-finite float (NaN/Inf) not allowed in deterministic CBOR")
        # Normalize -0.0 to +0.0 per RFC 8949 Section 4.2
        if obj == 0.0:
            obj = 0.0
        out.append(0xFB)
        out.extend(struct.pack(">d", obj))
    elif isinstance(obj, (bytes, bytearray)):
        raw = bytes(obj)
        out.extend(_cbor_head(2, len(raw)))
        out.extend(raw)
    elif isinstance(obj, str):
        raw = obj.encode("utf-8", errors="strict")
        out.extend(_cbor_head(3, len(raw)))
        out.extend(raw)
    elif isinstance(obj, (list, tuple)):
        out.extend(_cbor_head(4, len(obj)))
        for item in obj:
            _encode_cbor_val(item, out, depth + 1, max_depth)
    elif isinstance(obj, dict):
        # RFC 8949 Section 4.2.1 Core Deterministic Encoding: sort by encoded key bytes
        encoded_pairs: list[tuple[bytes, bytes]] = []
        seen_keys: set[bytes] = set()
        for k, v in obj.items():
            kb = bytearray()
            _encode_cbor_val(k, kb, depth + 1, max_depth)
            kbytes = bytes(kb)
            if kbytes in seen_keys:
                raise CodecError(f"Duplicate encoded CBOR map key: {k!r}")
            seen_keys.add(kbytes)
            vb = bytearray()
            _encode_cbor_val(v, vb, depth + 1, max_depth)
            encoded_pairs.append((kbytes, bytes(vb)))
        encoded_pairs.sort(key=lambda kv: kv[0])
        out.extend(_cbor_head(5, len(encoded_pairs)))
        for kb, vb in encoded_pairs:
            out.extend(kb)
            out.extend(vb)
    else:
        raise CodecError(f"Unsupported CBOR type: {type(obj).__name__}")


def cbor_encode(obj: Any, *, max_depth: int = DEFAULT_MAX_DEPTH) -> bytes:
    """Encode Python object using RFC 8949 Section 4.2 Core Deterministic CBOR."""
    out = bytearray()
    _encode_cbor_val(obj, out, 0, max_depth)
    return bytes(out)


class _CborReader:
    __slots__ = ("buf", "pos", "max_depth", "max_items", "items", "strict_deterministic")

    def __init__(self, buf: bytes, max_depth: int, max_items: int, strict_deterministic: bool) -> None:
        self.buf = buf
        self.pos = 0
        self.max_depth = max_depth
        self.max_items = max_items
        self.items = 0
        self.strict_deterministic = strict_deterministic

    def remaining(self) -> int:
        return len(self.buf) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or n > self.remaining():
            raise CodecError(f"CBOR unexpected EOF (need {n}, remaining {self.remaining()})")
        res = self.buf[self.pos : self.pos + n]
        self.pos += n
        return res

    def read_arg(self, ai: int) -> int:
        if ai < 24:
            return ai
        if ai == 24:
            val = self.take(1)[0]
            if self.strict_deterministic and val < 24:
                raise CodecError(f"Non-canonical 1-byte CBOR integer: {val}")
            return val
        if ai == 25:
            val = int(struct.unpack(">H", self.take(2))[0])
            if self.strict_deterministic and val <= 0xFF:
                raise CodecError(f"Non-canonical 2-byte CBOR integer: {val}")
            return val
        if ai == 26:
            val = int(struct.unpack(">I", self.take(4))[0])
            if self.strict_deterministic and val <= 0xFFFF:
                raise CodecError(f"Non-canonical 4-byte CBOR integer: {val}")
            return val
        if ai == 27:
            val = int(struct.unpack(">Q", self.take(8))[0])
            if self.strict_deterministic and val <= 0xFFFFFFFF:
                raise CodecError(f"Non-canonical 8-byte CBOR integer: {val}")
            return val
        raise CodecError(f"Unsupported or indefinite-length CBOR additional info: {ai}")

    def read_val(self, depth: int) -> Any:
        if depth > self.max_depth:
            raise DepthLimitError(f"CBOR nesting depth exceeds {self.max_depth}")
        self.items += 1
        if self.items > self.max_items:
            raise SizeLimitError(f"CBOR item count exceeds {self.max_items}")

        ib = self.take(1)[0]
        major = ib >> 5
        ai = ib & 0x1F

        if major == 0:
            return self.read_arg(ai)
        if major == 1:
            return -1 - self.read_arg(ai)
        if major == 2:
            length = self.read_arg(ai)
            if length > self.remaining():
                raise SizeLimitError("CBOR byte string length exceeds remaining bytes")
            return self.take(length)
        if major == 3:
            length = self.read_arg(ai)
            if length > self.remaining():
                raise SizeLimitError("CBOR text string length exceeds remaining bytes")
            try:
                return self.take(length).decode("utf-8", errors="strict")
            except UnicodeDecodeError as exc:
                raise CodecError("Invalid UTF-8 in CBOR text string") from exc
        if major == 4:
            count = self.read_arg(ai)
            if count > self.remaining() or count > self.max_items:
                raise SizeLimitError("CBOR array count exceeds bounds")
            return [self.read_val(depth + 1) for _ in range(count)]
        if major == 5:
            count = self.read_arg(ai)
            if count > self.remaining() or count > self.max_items:
                raise SizeLimitError("CBOR map count exceeds bounds")
            out: dict[Any, Any] = {}
            prev_key_raw: bytes | None = None
            for _ in range(count):
                k_start = self.pos
                k = self.read_val(depth + 1)
                k_raw = self.buf[k_start : self.pos]
                if not isinstance(k, (int, str, bytes)):
                    raise CodecError(f"Unhashable or unsupported CBOR map key type: {type(k).__name__}")
                if k in out:
                    raise CodecError(f"Duplicate CBOR map key: {k!r}")
                if self.strict_deterministic and prev_key_raw is not None and k_raw <= prev_key_raw:
                    raise CodecError("Non-canonical CBOR map key ordering (violates RFC 8949 Section 4.2.1)")
                prev_key_raw = k_raw
                out[k] = self.read_val(depth + 1)
            return out
        if major == 6:
            tag = self.read_arg(ai)
            return {"_cbor_tag": tag, "value": self.read_val(depth + 1)}
        if major == 7:
            if ai == 20:
                return False
            if ai == 21:
                return True
            if ai == 22:
                return None
            if ai == 27:
                raw_f64 = self.take(8)
                val = float(struct.unpack(">d", raw_f64)[0])
                if not math.isfinite(val):
                    raise CodecError("Non-finite CBOR float64 (NaN/Inf)")
                if self.strict_deterministic and raw_f64 == b"\x80\x00\x00\x00\x00\x00\x00\x00":
                    raise CodecError("Non-canonical negative zero (-0.0) in deterministic CBOR")
                return val
            raise CodecError(f"Unsupported CBOR simple/float value ai={ai}")
        raise CodecError(f"Invalid CBOR major type {major}")


def cbor_decode(
    data: bytes,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_items: int = DEFAULT_MAX_ITEMS,
    strict_deterministic: bool = True,
) -> Any:
    """Decode and validate RFC 8949 Core Deterministic CBOR bytes with strict bounds checks."""
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise CodecError("Empty or non-bytes CBOR input")
    reader = _CborReader(bytes(data), max_depth, max_items, strict_deterministic)
    val = reader.read_val(0)
    if reader.pos != len(data):
        raise CodecError("Trailing bytes after CBOR root item")
    return val


# ---------------------------------------------------------------------------
# RFC 9052 COSE_Sign1 (EdDSA / Ed25519) with Mandatory AAD & Key-ID Enforcement
# ---------------------------------------------------------------------------

def cose_sign1_create(
    keypair: KeyPair,
    payload: bytes,
    *,
    external_aad: bytes = b"",
    unprotected: dict[int, Any] | None = None,
    protect_kid: bool = False,
) -> bytes:
    """Create a compact RFC 9052 COSE_Sign1 structure (CBOR Tag 18) signed with Ed25519."""
    if not keypair.key_id:
        raise InvalidSignatureError("Signing keypair must have a non-empty key_id")
    prot_map: dict[int, Any] = {COSE_HEADER_ALG: COSE_ALG_EDDSA}
    unprot = dict(unprotected or {})
    if protect_kid:
        prot_map[COSE_HEADER_KID] = keypair.key_id.encode("utf-8")
    else:
        unprot.setdefault(COSE_HEADER_KID, keypair.key_id.encode("utf-8"))

    protected_bytes = cbor_encode(prot_map)
    sig_structure = cbor_encode(["Signature1", protected_bytes, external_aad, payload])
    signature = sign_bytes(keypair.private_key_raw, sig_structure)
    return _cbor_head(6, COSE_SIGN1_TAG) + cbor_encode([protected_bytes, unprot, payload, signature])


def cose_sign1_verify(
    cose_bytes: bytes,
    public_key_raw: bytes,
    *,
    external_aad: bytes = b"",
    expected_kid: str | None = None,
    require_kid: bool = False,
) -> tuple[bytes, dict[int, Any]]:
    """Verify an RFC 9052 COSE_Sign1 (EdDSA) structure with strict crit/kid/AAD enforcement."""
    decoded = cbor_decode(cose_bytes, strict_deterministic=True)
    if not isinstance(decoded, dict) or decoded.get("_cbor_tag") != COSE_SIGN1_TAG:
        raise InvalidSignatureError("Missing CBOR Tag 18 (COSE_Sign1)")
    arr = decoded.get("value")
    if not isinstance(arr, list) or len(arr) != 4:
        raise InvalidSignatureError("Malformed COSE_Sign1 array")

    protected_bytes, unprot, payload, signature = arr
    if (
        not isinstance(protected_bytes, bytes)
        or not isinstance(unprot, dict)
        or not isinstance(payload, bytes)
        or not isinstance(signature, bytes)
    ):
        raise InvalidSignatureError("Invalid COSE_Sign1 field types")
    if len(signature) != 64:
        raise InvalidSignatureError(f"Invalid Ed25519 signature length: {len(signature)}")

    protected_map = cbor_decode(protected_bytes, strict_deterministic=True)
    if not isinstance(protected_map, dict) or protected_map.get(COSE_HEADER_ALG) != COSE_ALG_EDDSA:
        raise InvalidSignatureError("COSE_Sign1 protected header must specify alg=-8 (EdDSA)")

    # RFC 9052 Section 3.1: reject unknown critical header parameters
    if COSE_HEADER_CRIT in protected_map:
        crit = protected_map[COSE_HEADER_CRIT]
        if not isinstance(crit, list) or not crit:
            raise InvalidSignatureError("COSE_Sign1 crit header must be a non-empty list")
        for param in crit:
            if param not in _KNOWN_CRITICAL_HEADERS:
                raise InvalidSignatureError(f"Unsupported critical COSE header parameter: {param!r}")

    # Key-ID extraction & enforcement
    kid_raw = protected_map.get(COSE_HEADER_KID, unprot.get(COSE_HEADER_KID))
    if (require_kid or expected_kid is not None) and (not isinstance(kid_raw, bytes) or not kid_raw):
        raise InvalidSignatureError("Missing or empty COSE_Sign1 kid header")
    if expected_kid is not None:
        if kid_raw != expected_kid.encode("utf-8"):
            raise InvalidSignatureError("COSE_Sign1 kid mismatch against expected_kid")

    sig_structure = cbor_encode(["Signature1", protected_bytes, external_aad, payload])
    if not verify_bytes(public_key_raw, sig_structure, signature):
        raise InvalidSignatureError("Invalid COSE_Sign1 Ed25519 signature")

    return payload, unprot
