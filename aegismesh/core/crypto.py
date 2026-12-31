"""Real Ed25519 cryptography, SD-JWT selective disclosure, compression, and offline revocation."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import zlib
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

COMPRESSION_MAGIC = b"AGZ1"
MAX_DECOMPRESSED_BYTES = 4 * 1024 * 1024  # 4 MiB anti-zip-bomb ceiling


class AegisCryptoError(Exception):
    """Base exception for AegisMesh cryptographic failures."""


class InvalidSignatureError(AegisCryptoError):
    """Raised when an Ed25519 signature or digest check fails."""


class ExpiredCredentialError(AegisCryptoError):
    """Raised when a credential is expired or not yet valid."""


class RevokedCredentialError(AegisCryptoError):
    """Raised when a credential index is marked revoked in a signed bitstring."""


class DecompressionError(AegisCryptoError):
    """Raised when payload decompression fails or exceeds safety limits."""


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data: str) -> bytes:
    if not isinstance(data, str):
        raise AegisCryptoError("Base64url input must be a string")
    padding = "=" * (-len(data) % 4)
    try:
        return base64.urlsafe_b64decode(data + padding)
    except Exception as exc:
        raise AegisCryptoError(f"Invalid base64url encoding: {exc}") from exc


def canonical_json(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON encoding (RFC 8785 subset)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_b64url(data: bytes) -> str:
    return b64url_encode(hashlib.sha256(data).digest())


def compress_payload(data: bytes) -> bytes:
    """Compress payload with zlib level 9 and AGZ1 framing."""
    return COMPRESSION_MAGIC + zlib.compress(data, level=9)


def decompress_payload(data: bytes, max_bytes: int = MAX_DECOMPRESSED_BYTES) -> bytes:
    """Decompress AGZ1 payload with strict anti-zip-bomb size ceiling."""
    if not data.startswith(COMPRESSION_MAGIC):
        raise DecompressionError("Missing AGZ1 compression magic header")
    raw_stream = data[len(COMPRESSION_MAGIC) :]
    decompressor = zlib.decompressobj()
    try:
        out = decompressor.decompress(raw_stream, max_bytes + 1)
        if len(out) > max_bytes or decompressor.unconsumed_tail:
            raise DecompressionError(
                f"Decompressed payload exceeds safety cap of {max_bytes} bytes"
            )
        tail = decompressor.flush()
        if len(out) + len(tail) > max_bytes:
            raise DecompressionError(
                f"Decompressed payload exceeds safety cap of {max_bytes} bytes"
            )
        return out + tail
    except DecompressionError:
        raise
    except zlib.error as exc:
        raise DecompressionError(f"Corrupt compressed stream: {exc}") from exc


def key_id_from_public(public_key_raw: bytes) -> str:
    """Derive deterministic Aegis ID from raw 32-byte Ed25519 public key."""
    if len(public_key_raw) != 32:
        raise AegisCryptoError("Ed25519 raw public key must be 32 bytes")
    digest = hashlib.sha256(public_key_raw).hexdigest()[:32]
    return f"aegis:ed25519:{digest}"


@dataclass(frozen=True)
class KeyPair:
    """Ed25519 identity keypair."""

    key_id: str
    private_key_raw: bytes
    public_key_raw: bytes

    def to_dict(self, include_private: bool = True) -> dict[str, str]:
        out = {
            "key_id": self.key_id,
            "alg": "Ed25519",
            "public_key_b64": b64url_encode(self.public_key_raw),
        }
        if include_private:
            out["private_key_b64"] = b64url_encode(self.private_key_raw)
        return out

    @classmethod
    def from_dict(cls, data: dict[str, str]) -> "KeyPair":
        priv_raw = b64url_decode(data["private_key_b64"])
        pub_raw = b64url_decode(data["public_key_b64"])
        expected_id = key_id_from_public(pub_raw)
        if data.get("key_id") and data["key_id"] != expected_id:
            raise AegisCryptoError("Key ID does not match public key hash")
        # Verify private key matches public key
        priv_obj = Ed25519PrivateKey.from_private_bytes(priv_raw)
        derived_pub = priv_obj.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        if derived_pub != pub_raw:
            raise AegisCryptoError("Private key does not correspond to public key")
        return cls(
            key_id=expected_id,
            private_key_raw=priv_raw,
            public_key_raw=pub_raw,
        )


def generate_keypair() -> KeyPair:
    """Generate a fresh cryptographically secure Ed25519 keypair."""
    priv = Ed25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return KeyPair(
        key_id=key_id_from_public(pub_raw),
        private_key_raw=priv_raw,
        public_key_raw=pub_raw,
    )


def sign_bytes(private_key_raw: bytes, message: bytes) -> bytes:
    """Sign arbitrary bytes with a raw 32-byte Ed25519 private key."""
    if len(private_key_raw) != 32:
        raise AegisCryptoError("Ed25519 raw private key must be 32 bytes")
    priv = Ed25519PrivateKey.from_private_bytes(private_key_raw)
    return priv.sign(message)


def verify_bytes(public_key_raw: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature; returns True if valid, False otherwise."""
    if len(public_key_raw) != 32 or len(signature) != 64:
        return False
    try:
        pub = Ed25519PublicKey.from_public_bytes(public_key_raw)
        pub.verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


# ---------------------------------------------------------------------------
# Offline Revocation Bitstring
# ---------------------------------------------------------------------------

class RevocationList:
    """Signed, zlib-compressed revocation bitstring for 100% offline checks."""

    DOMAIN_PREFIX = b"AEGIS-REVOCATION-V1\n"

    def __init__(
        self,
        issuer_id: str,
        size: int = 16384,
        seq: int = 1,
        revoked_indices: set[int] | None = None,
    ) -> None:
        if size <= 0 or size % 8 != 0:
            raise ValueError("Bitstring size must be a positive multiple of 8")
        self.issuer_id = issuer_id
        self.size = size
        self.seq = seq
        self._bits = bytearray(size // 8)
        if revoked_indices:
            for idx in revoked_indices:
                self.revoke(idx)

    def revoke(self, index: int) -> None:
        if index < 0 or index >= self.size:
            raise ValueError(f"Revocation index {index} out of range [0, {self.size})")
        self._bits[index // 8] |= 1 << (7 - (index % 8))

    def is_revoked(self, index: int) -> bool:
        if index < 0 or index >= self.size:
            raise ValueError(f"Revocation index {index} out of range [0, {self.size})")
        return bool(self._bits[index // 8] & (1 << (7 - (index % 8))))

    def export_signed(self, issuer_private_key_raw: bytes, iat: int | None = None) -> dict[str, Any]:
        body = {
            "version": "0.1",
            "iss": self.issuer_id,
            "seq": self.seq,
            "iat": int(time.time()) if iat is None else int(iat),
            "size": self.size,
            "bitstring_z_b64": b64url_encode(compress_payload(bytes(self._bits))),
        }
        sig = sign_bytes(issuer_private_key_raw, self.DOMAIN_PREFIX + canonical_json(body))
        body["sig"] = b64url_encode(sig)
        return body

    @classmethod
    def verify_and_load(
        cls,
        signed_doc: dict[str, Any],
        issuer_public_key_raw: bytes,
    ) -> "RevocationList":
        if "sig" not in signed_doc:
            raise InvalidSignatureError("Revocation list missing signature")
        expected_iss = key_id_from_public(issuer_public_key_raw)
        if signed_doc.get("iss") != expected_iss:
            raise InvalidSignatureError("Revocation list issuer does not match public key")
        sig = b64url_decode(signed_doc["sig"])
        body = {k: v for k, v in signed_doc.items() if k != "sig"}
        if not verify_bytes(issuer_public_key_raw, cls.DOMAIN_PREFIX + canonical_json(body), sig):
            raise InvalidSignatureError("Invalid Ed25519 signature on revocation list")
        compressed = b64url_decode(body["bitstring_z_b64"])
        raw_bits = decompress_payload(compressed)
        size = int(body["size"])
        if len(raw_bits) * 8 != size:
            raise AegisCryptoError("Revocation bitstring length mismatch")
        rl = cls(issuer_id=body["iss"], size=size, seq=int(body["seq"]))
        rl._bits = bytearray(raw_bits)
        return rl


# ---------------------------------------------------------------------------
# Selective Disclosure Credential (SD-JWT Compatible)
# ---------------------------------------------------------------------------

def issue_sd_credential(
    issuer_keypair: KeyPair,
    subject_id: str,
    claims: dict[str, Any],
    vct: str = "AegisCredential",
    revocation_index: int | None = None,
    ttl_seconds: int = 365 * 24 * 3600,
    iat: int | None = None,
) -> str:
    """Issue a signed SD-JWT credential with salted selective-disclosure claims."""
    now = int(time.time()) if iat is None else int(iat)
    disclosures: list[str] = []
    digests: list[str] = []

    for claim_name, claim_value in sorted(claims.items()):
        salt = b64url_encode(secrets.token_bytes(16))
        disc_b64 = b64url_encode(canonical_json([salt, claim_name, claim_value]))
        digest = sha256_b64url(disc_b64.encode("ascii"))
        disclosures.append(disc_b64)
        digests.append(digest)

    digests.sort()

    header = {
        "alg": "EdDSA",
        "typ": "aegis+sd-jwt",
        "kid": issuer_keypair.key_id,
    }
    payload: dict[str, Any] = {
        "iss": issuer_keypair.key_id,
        "sub": subject_id,
        "vct": vct,
        "iat": now,
        "exp": now + int(ttl_seconds),
        "_sd_alg": "sha-256",
        "_sd": digests,
    }
    if revocation_index is not None:
        payload["rev_idx"] = int(revocation_index)

    header_b64 = b64url_encode(canonical_json(header))
    payload_b64 = b64url_encode(canonical_json(payload))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_b64 = b64url_encode(sign_bytes(issuer_keypair.private_key_raw, signing_input))

    jwt_part = f"{header_b64}.{payload_b64}.{sig_b64}"
    if disclosures:
        return jwt_part + "~" + "~".join(disclosures) + "~"
    return jwt_part + "~"


def present_sd_credential(sd_jwt: str, disclose_keys: list[str]) -> str:
    """Filter an SD-JWT to disclose ONLY the requested claim names."""
    parts = sd_jwt.split("~")
    if len(parts) < 2:
        raise AegisCryptoError("Malformed SD-JWT format")
    jwt_part = parts[0]
    raw_disclosures = [p for p in parts[1:] if p]
    wanted = set(disclose_keys)
    kept: list[str] = []
    for disc in raw_disclosures:
        decoded = json.loads(b64url_decode(disc).decode("utf-8"))
        if not isinstance(decoded, list) or len(decoded) != 3:
            raise AegisCryptoError("Malformed disclosure array")
        _, claim_name, _ = decoded
        if claim_name in wanted:
            kept.append(disc)
    if kept:
        return jwt_part + "~" + "~".join(kept) + "~"
    return jwt_part + "~"


def verify_sd_credential(
    sd_jwt: str,
    issuer_public_key_raw: bytes,
    revocation_list: dict[str, Any] | RevocationList | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify an SD-JWT credential 100% offline against issuer public key & optional revocation list."""
    if not isinstance(sd_jwt, str) or "~" not in sd_jwt:
        raise InvalidSignatureError("Malformed SD-JWT: missing '~' delimiter")

    parts = sd_jwt.split("~")
    jwt_part = parts[0]
    disclosures = [p for p in parts[1:] if p]

    jwt_segments = jwt_part.split(".")
    if len(jwt_segments) != 3:
        raise InvalidSignatureError("Malformed JWS segment in SD-JWT")
    header_b64, payload_b64, sig_b64 = jwt_segments

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig_bytes = b64url_decode(sig_b64)
    if not verify_bytes(issuer_public_key_raw, signing_input, sig_bytes):
        raise InvalidSignatureError("Ed25519 signature verification failed")

    try:
        header = json.loads(b64url_decode(header_b64).decode("utf-8"))
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise InvalidSignatureError(f"Corrupt JWS JSON: {exc}") from exc

    if header.get("alg") != "EdDSA" or header.get("typ") != "aegis+sd-jwt":
        raise InvalidSignatureError("Unsupported SD-JWT header algorithm or type")

    expected_iss = key_id_from_public(issuer_public_key_raw)
    if payload.get("iss") != expected_iss:
        raise InvalidSignatureError("Issuer ID in payload does not match public key")

    check_time = int(time.time()) if now is None else int(now)
    if check_time > int(payload["exp"]):
        raise ExpiredCredentialError("Credential has expired")
    if check_time + 60 < int(payload["iat"]):
        raise ExpiredCredentialError("Credential issued in the future")

    if payload.get("_sd_alg") != "sha-256":
        raise InvalidSignatureError("Unsupported _sd_alg")

    allowed_digests = set(payload.get("_sd", []))
    seen_digests: set[str] = set()
    disclosed_claims: dict[str, Any] = {}

    for disc in disclosures:
        digest = sha256_b64url(disc.encode("ascii"))
        if digest not in allowed_digests:
            raise InvalidSignatureError("Tampered or unauthorized disclosure detected")
        if digest in seen_digests:
            raise InvalidSignatureError("Duplicate disclosure detected")
        seen_digests.add(digest)
        try:
            triple = json.loads(b64url_decode(disc).decode("utf-8"))
        except Exception as exc:
            raise InvalidSignatureError(f"Corrupt disclosure JSON: {exc}") from exc
        if not isinstance(triple, list) or len(triple) != 3:
            raise InvalidSignatureError("Disclosure must be [salt, key, value]")
        _, claim_name, claim_value = triple
        if claim_name in disclosed_claims:
            raise InvalidSignatureError(f"Duplicate claim key '{claim_name}'")
        disclosed_claims[claim_name] = claim_value

    revocation_checked = False
    if revocation_list is not None:
        rl = (
            revocation_list
            if isinstance(revocation_list, RevocationList)
            else RevocationList.verify_and_load(revocation_list, issuer_public_key_raw)
        )
        if rl.issuer_id != expected_iss:
            raise InvalidSignatureError("Revocation list issuer mismatch")
        if "rev_idx" in payload and payload["rev_idx"] is not None:
            if rl.is_revoked(int(payload["rev_idx"])):
                raise RevokedCredentialError(
                    f"Credential revocation index {payload['rev_idx']} is REVOKED"
                )
        revocation_checked = True

    return {
        "valid": True,
        "iss": payload["iss"],
        "sub": payload["sub"],
        "vct": payload.get("vct"),
        "iat": payload["iat"],
        "exp": payload["exp"],
        "rev_idx": payload.get("rev_idx"),
        "revocation_checked": revocation_checked,
        "disclosed_claims": disclosed_claims,
        "total_claims": len(allowed_digests),
        "hidden_claims": len(allowed_digests) - len(disclosed_claims),
    }
