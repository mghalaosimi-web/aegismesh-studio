"""Air-Gapped Sneakernet Bundle (.aegispack) with pre-decompression signature verification."""

from __future__ import annotations

import hashlib
import json
import struct
import time
import uuid
import zlib
from dataclasses import dataclass
from typing import Any

from aegismesh.core.crypto import (
    AegisCryptoError,
    KeyPair,
    canonical_json,
    sign_bytes,
    verify_bytes,
)

BUNDLE_MAGIC = b"AEGP"
BUNDLE_VERSION = 1
COMP_NONE = 0x00
COMP_ZLIB = 0x01
HEADER_STRUCT = struct.Struct(">4sHHBBIIH")  # 20 bytes
MAX_MANIFEST_BYTES = 1 * 1024 * 1024
MAX_COMPRESSED_BYTES = 64 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
MAX_EXPANSION_RATIO = 20
STREAM_DECOMPRESS_CHUNK = 64 * 1024
ED25519_SIG_LEN = 64


class BundleError(AegisCryptoError):
    """Base error for .aegispack air-gapped transfer bundles."""


class BundleFormatError(BundleError):
    """Raised on malformed header, truncated bytes, or unsupported version."""


class BundleIntegrityError(BundleError):
    """Raised when signature or payload SHA-256 verification fails."""


class BundleExpiredError(BundleError):
    """Raised when bundle expiration timestamp has passed."""


class BundleReplayError(BundleError):
    """Raised when an already-imported .aegispack bundle is replayed."""


class BundleBombError(BundleError):
    """Raised when compressed payload exceeds safe decompression expansion limits."""


@dataclass(frozen=True)
class BundleManifest:
    bundle_id: str
    issuer_node_id: str
    bundle_seq: int
    created_at_ms: int
    expires_at_ms: int
    payload_sha256: str
    uncompressed_bytes: int
    max_expansion_ratio: int
    counts: dict[str, int]


def decompress_bounded_zlib(
    wire_payload: bytes,
    *,
    max_bytes: int,
    max_ratio: int = MAX_EXPANSION_RATIO,
    chunk_size: int = STREAM_DECOMPRESS_CHUNK,
) -> bytes:
    """Stream-decompress zlib payload while strictly enforcing byte and expansion-ratio caps."""
    if max_bytes < 0 or max_bytes > MAX_UNCOMPRESSED_BYTES:
        raise BundleBombError("Decompression byte cap out of allowed bounds")
    if max_ratio < 1 or max_ratio > MAX_EXPANSION_RATIO:
        raise BundleBombError("Decompression expansion ratio out of allowed bounds")

    ratio_cap = len(wire_payload) * max_ratio if len(wire_payload) > 0 else 0
    hard_limit = min(max_bytes, ratio_cap, MAX_UNCOMPRESSED_BYTES)

    decomp = zlib.decompressobj()
    chunks: list[bytes] = []
    total_out = 0
    offset = 0
    n = len(wire_payload)

    try:
        while offset < n:
            in_chunk = wire_payload[offset : offset + chunk_size]
            offset += len(in_chunk)
            remaining = hard_limit - total_out
            out = decomp.decompress(in_chunk, remaining + 1)
            total_out += len(out)
            if total_out > hard_limit or decomp.unconsumed_tail:
                raise BundleBombError(
                    f"Streaming decompression exceeded safe cap ({hard_limit} bytes / {max_ratio}x)"
                )
            if out:
                chunks.append(out)

        tail = decomp.flush(max(1, (hard_limit - total_out) + 1))
        total_out += len(tail)
        if total_out > hard_limit or not decomp.eof:
            raise BundleBombError("Decompressed stream exceeded safe cap or incomplete zlib stream")
        if tail:
            chunks.append(tail)
    except BundleBombError:
        raise
    except zlib.error as exc:
        raise BundleIntegrityError(f"Corrupt compressed bundle payload: {exc}") from exc

    return b"".join(chunks)


def pack_bundle(
    *,
    issuer_keypair: KeyPair,
    envelopes: list[dict[str, Any]] | None = None,
    revocation_deltas: list[dict[str, Any]] | None = None,
    key_rotation_certs: list[dict[str, Any]] | None = None,
    sth_checkpoints: list[dict[str, Any]] | None = None,
    bundle_seq: int = 1,
    ttl_seconds: int = 7 * 86400,
    compress: bool = True,
    bundle_id: str | None = None,
    now_ms: int | None = None,
) -> bytes:
    """Pack and Ed25519-sign an air-gapped .aegispack binary bundle."""
    ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
    payload_obj = {
        "envelopes": list(envelopes or []),
        "revocation_deltas": list(revocation_deltas or []),
        "key_rotation_certs": list(key_rotation_certs or []),
        "sth_checkpoints": list(sth_checkpoints or []),
    }
    raw_payload = canonical_json(payload_obj)
    payload_sha256 = hashlib.sha256(raw_payload).hexdigest()

    if compress:
        comp_flag = COMP_ZLIB
        wire_payload = zlib.compress(raw_payload, level=9)
    else:
        comp_flag = COMP_NONE
        wire_payload = raw_payload

    manifest_obj = {
        "bundle_id": bundle_id or uuid.uuid4().hex,
        "issuer_node_id": issuer_keypair.key_id,
        "bundle_seq": int(bundle_seq),
        "created_at_ms": ts,
        "expires_at_ms": ts + int(ttl_seconds) * 1000,
        "payload_sha256": payload_sha256,
        "uncompressed_bytes": len(raw_payload),
        "max_expansion_ratio": MAX_EXPANSION_RATIO,
        "counts": {k: len(v) for k, v in payload_obj.items()},
    }
    manifest_bytes = canonical_json(manifest_obj)

    header = HEADER_STRUCT.pack(
        BUNDLE_MAGIC,
        BUNDLE_VERSION,
        0,
        comp_flag,
        0,
        len(manifest_bytes),
        len(wire_payload),
        ED25519_SIG_LEN,
    )
    digest = hashlib.sha256(header + manifest_bytes + wire_payload).digest()
    sig = sign_bytes(issuer_keypair.private_key_raw, b"AEGIS-PACK-V1\x00" + digest)
    return header + manifest_bytes + wire_payload + sig


def verify_and_unpack_bundle(
    raw: bytes,
    trusted_issuers: dict[str, bytes],
    *,
    now_ms: int | None = None,
) -> tuple[BundleManifest, dict[str, Any]]:
    """Verify Ed25519 signature BEFORE decompression, then stream-unpack .aegispack payload."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < HEADER_STRUCT.size:
        raise BundleFormatError("Truncated .aegispack header")

    magic, version, _flags, comp_flag, _res, m_len, p_len, s_len = HEADER_STRUCT.unpack(
        raw[: HEADER_STRUCT.size]
    )
    if magic != BUNDLE_MAGIC:
        raise BundleFormatError("Invalid .aegispack magic header")
    if version != BUNDLE_VERSION:
        raise BundleFormatError(f"Unsupported .aegispack version: {version}")
    if m_len > MAX_MANIFEST_BYTES or p_len > MAX_COMPRESSED_BYTES or s_len != ED25519_SIG_LEN:
        raise BundleFormatError("Bundle section lengths out of allowed bounds")

    expected_total = HEADER_STRUCT.size + m_len + p_len + s_len
    if len(raw) != expected_total:
        raise BundleFormatError(
            f"Bundle length mismatch: expected {expected_total}, got {len(raw)}"
        )

    header = bytes(raw[: HEADER_STRUCT.size])
    m_start = HEADER_STRUCT.size
    p_start = m_start + m_len
    s_start = p_start + p_len

    manifest_bytes = bytes(raw[m_start:p_start])
    wire_payload = bytes(raw[p_start:s_start])
    sig = bytes(raw[s_start:])

    try:
        m_dict = json.loads(manifest_bytes.decode("utf-8"))
    except Exception as exc:
        raise BundleFormatError(f"Corrupt bundle manifest JSON: {exc}") from exc

    issuer_id = m_dict.get("issuer_node_id")
    issuer_pub = trusted_issuers.get(str(issuer_id))
    if issuer_pub is None:
        raise BundleIntegrityError(f"Untrusted bundle issuer: {issuer_id!r}")

    # Verify Ed25519 signature BEFORE any decompression
    digest = hashlib.sha256(header + manifest_bytes + wire_payload).digest()
    if not verify_bytes(issuer_pub, b"AEGIS-PACK-V1\x00" + digest, sig):
        raise BundleIntegrityError("Invalid Ed25519 signature on .aegispack bundle")

    ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
    if ts > int(m_dict["expires_at_ms"]):
        raise BundleExpiredError("Air-gapped bundle has expired")

    uncompressed_declared = int(m_dict["uncompressed_bytes"])
    raw_ratio = int(m_dict.get("max_expansion_ratio", MAX_EXPANSION_RATIO))
    if uncompressed_declared < 0 or raw_ratio < 1:
        raise BundleFormatError("Invalid manifest decompression parameters")
    max_ratio = min(raw_ratio, MAX_EXPANSION_RATIO)
    if uncompressed_declared > MAX_UNCOMPRESSED_BYTES:
        raise BundleBombError("Declared uncompressed bundle size exceeds limit")
    if comp_flag == COMP_ZLIB and p_len > 0 and (uncompressed_declared / p_len) > max_ratio:
        raise BundleBombError("Bundle exceeds maximum safe compression expansion ratio")

    if comp_flag == COMP_NONE:
        raw_payload = wire_payload
    elif comp_flag == COMP_ZLIB:
        raw_payload = decompress_bounded_zlib(
            wire_payload,
            max_bytes=uncompressed_declared,
            max_ratio=max_ratio,
        )
        if len(raw_payload) != uncompressed_declared:
            raise BundleBombError("Actual decompressed size does not match declared size")
    else:
        raise BundleFormatError(f"Unsupported compression flag: {comp_flag}")

    if hashlib.sha256(raw_payload).hexdigest() != m_dict["payload_sha256"]:
        raise BundleIntegrityError("Uncompressed payload SHA-256 mismatch")

    try:
        payload_obj = json.loads(raw_payload.decode("utf-8"))
    except Exception as exc:
        raise BundleFormatError(f"Corrupt bundle payload JSON: {exc}") from exc

    manifest = BundleManifest(
        bundle_id=str(m_dict["bundle_id"]),
        issuer_node_id=str(issuer_id),
        bundle_seq=int(m_dict["bundle_seq"]),
        created_at_ms=int(m_dict["created_at_ms"]),
        expires_at_ms=int(m_dict["expires_at_ms"]),
        payload_sha256=str(m_dict["payload_sha256"]),
        uncompressed_bytes=uncompressed_declared,
        max_expansion_ratio=max_ratio,
        counts=dict(m_dict.get("counts", {})),
    )
    return manifest, payload_obj
