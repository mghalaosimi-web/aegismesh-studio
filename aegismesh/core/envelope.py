"""Zero-trust Signed Envelope construction and verification (AEGIS-RFC-0001)."""

from __future__ import annotations

import json
import secrets
import time
import uuid
from typing import Any

from aegismesh.core.crypto import (
    AegisCryptoError,
    InvalidSignatureError,
    KeyPair,
    b64url_decode,
    b64url_encode,
    canonical_json,
    compress_payload,
    decompress_payload,
    key_id_from_public,
    sha256_hex,
    sign_bytes,
    verify_bytes,
)

ENVELOPE_DOMAIN_PREFIX = b"AEGIS-ENVELOPE-V1\n"
ENVELOPE_VERSION = "0.1"


class EnvelopeError(AegisCryptoError):
    """Base error for Signed Envelope validation."""


class TimestampSkewError(EnvelopeError):
    """Raised when envelope timestamp exceeds permitted clock skew."""


class RecipientMismatchError(EnvelopeError):
    """Raised when envelope recipient does not match local node."""


def create_signed_envelope(
    sender_keypair: KeyPair,
    recipient_id: str,
    payload: dict[str, Any],
    compress: bool = True,
    msg_id: str | None = None,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Create and Ed25519-sign a canonical AegisMesh exchange envelope."""
    raw_payload = canonical_json(payload)
    payload_hash = sha256_hex(raw_payload)
    wire_bytes = compress_payload(raw_payload) if compress else raw_payload

    body: dict[str, Any] = {
        "version": ENVELOPE_VERSION,
        "msg_id": msg_id or uuid.uuid4().hex,
        "sender": sender_keypair.key_id,
        "recipient": recipient_id,
        "timestamp": int(time.time()) if timestamp is None else int(timestamp),
        "nonce": nonce or b64url_encode(secrets.token_bytes(16)),
        "compressed": bool(compress),
        "payload_b64": b64url_encode(wire_bytes),
        "payload_sha256": payload_hash,
    }
    sig = sign_bytes(
        sender_keypair.private_key_raw,
        ENVELOPE_DOMAIN_PREFIX + canonical_json(body),
    )
    body["sig"] = b64url_encode(sig)
    return body


def verify_signed_envelope(
    envelope: dict[str, Any],
    sender_public_key_raw: bytes,
    expected_recipient_id: str | None = None,
    max_skew_seconds: int = 300,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify Ed25519 signature, recipient, freshness, and payload SHA-256."""
    required = {
        "version",
        "msg_id",
        "sender",
        "recipient",
        "timestamp",
        "nonce",
        "compressed",
        "payload_b64",
        "payload_sha256",
        "sig",
    }
    missing = required - set(envelope.keys())
    if missing:
        raise EnvelopeError(f"Envelope missing required fields: {sorted(missing)}")

    if envelope["version"] != ENVELOPE_VERSION:
        raise EnvelopeError(f"Unsupported envelope version: {envelope['version']}")

    if expected_recipient_id is not None and envelope["recipient"] != expected_recipient_id:
        raise RecipientMismatchError(
            f"Envelope recipient {envelope['recipient']} != expected {expected_recipient_id}"
        )

    expected_sender = key_id_from_public(sender_public_key_raw)
    if envelope["sender"] != expected_sender:
        raise InvalidSignatureError("Envelope sender ID does not match pinned public key")

    check_time = int(time.time()) if now is None else int(now)
    skew = abs(check_time - int(envelope["timestamp"]))
    if max_skew_seconds is not None and skew > max_skew_seconds:
        raise TimestampSkewError(
            f"Envelope timestamp skew {skew}s exceeds allowed ±{max_skew_seconds}s"
        )

    sig_bytes = b64url_decode(envelope["sig"])
    body = {k: v for k, v in envelope.items() if k != "sig"}
    if not verify_bytes(
        sender_public_key_raw,
        ENVELOPE_DOMAIN_PREFIX + canonical_json(body),
        sig_bytes,
    ):
        raise InvalidSignatureError("Envelope Ed25519 signature verification failed")

    wire_bytes = b64url_decode(envelope["payload_b64"])
    raw_payload = decompress_payload(wire_bytes) if envelope["compressed"] else wire_bytes
    if sha256_hex(raw_payload) != envelope["payload_sha256"]:
        raise InvalidSignatureError("Decompressed payload SHA-256 mismatch")

    try:
        decoded_payload = json.loads(raw_payload.decode("utf-8"))
    except Exception as exc:
        raise EnvelopeError(f"Invalid JSON payload: {exc}") from exc

    return decoded_payload
