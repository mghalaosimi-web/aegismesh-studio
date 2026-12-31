"""Revocation Bitstring Checkpoint Compaction with Sequential Hash-Chain Anti-Rollback."""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass
from typing import Any

from aegismesh.core.codec import encode_canonical
from aegismesh.core.crypto import (
    AegisCryptoError,
    InvalidSignatureError,
    KeyPair,
    RevocationList,
    b64url_decode,
    b64url_encode,
    compress_payload,
    decompress_payload,
    key_id_from_public,
    sha256_hex,
    sign_bytes,
    verify_bytes,
)

DOMAIN_REV_CHECKPOINT = b"AEGIS-REV-CHECKPOINT-V2\x00"
GENESIS_CHECKPOINT_HASH = "0" * 64


class RevocationRollbackError(AegisCryptoError):
    """Raised on sequence rollback, broken hash-chain, or silent un-revocation attempt."""


class RetiredIndexError(AegisCryptoError):
    """Raised when querying an index below a compacted checkpoint's retired base_offset."""


def _encode_sparse_deltas(sorted_indices: list[int]) -> bytes:
    """Encode sorted non-negative indices as delta-u32 stream compressed with AGZ1."""
    buf = bytearray()
    buf.extend(struct.pack(">I", len(sorted_indices)))
    prev = 0
    for idx in sorted_indices:
        delta = idx - prev
        buf.extend(struct.pack(">I", delta))
        prev = idx
    return compress_payload(bytes(buf))


def _decode_sparse_deltas(compressed: bytes, *, min_idx: int, max_size: int) -> set[int]:
    raw = decompress_payload(compressed)
    if len(raw) < 4:
        raise AegisCryptoError("Truncated sparse revocation stream")
    (count,) = struct.unpack(">I", raw[:4])
    expected_len = 4 + count * 4
    if len(raw) != expected_len:
        raise AegisCryptoError("Malformed sparse revocation stream length")
    out: set[int] = set()
    pos = 4
    acc = 0
    for i in range(count):
        (delta,) = struct.unpack(">I", raw[pos : pos + 4])
        pos += 4
        if i > 0 and delta == 0:
            raise AegisCryptoError("Non-strictly increasing sparse revocation delta")
        acc += delta
        if acc < min_idx or acc >= max_size:
            raise AegisCryptoError(f"Sparse revocation index {acc} out of bounds [{min_idx}, {max_size})")
        out.add(acc)
    return out


def _bits_from_indices(indices: set[int], base_offset: int, size: int) -> bytes:
    span = size - base_offset
    buf = bytearray(span // 8)
    for idx in indices:
        rel = idx - base_offset
        buf[rel // 8] |= 1 << (7 - (rel % 8))
    return bytes(buf)


def _indices_from_bits(raw_bits: bytes, base_offset: int) -> set[int]:
    out: set[int] = set()
    for byte_i, byte_val in enumerate(raw_bits):
        if byte_val == 0:
            continue
        base = base_offset + byte_i * 8
        for bit in range(8):
            if byte_val & (1 << (7 - bit)):
                out.add(base + bit)
    return out


@dataclass(frozen=True)
class RevocationCheckpoint:
    """Signed, compacted revocation checkpoint chained to the previous checkpoint hash."""

    issuer_id: str
    seq: int
    iat: int
    size: int
    base_offset: int
    prev_checkpoint_hash: str
    encoding: str  # "bitstring_z" | "rle_sparse_z"
    revoked_count: int
    bitstring_sha256: str
    payload_b64: str
    sig_b64: str

    def core_payload(self) -> dict[str, Any]:
        return {
            "issuer_id": self.issuer_id,
            "seq": self.seq,
            "iat": self.iat,
            "size": self.size,
            "base_offset": self.base_offset,
            "prev_checkpoint_hash": self.prev_checkpoint_hash,
            "encoding": self.encoding,
            "revoked_count": self.revoked_count,
            "bitstring_sha256": self.bitstring_sha256,
            "payload_b64": self.payload_b64,
        }

    def checkpoint_hash(self) -> str:
        return sha256_hex(DOMAIN_REV_CHECKPOINT + encode_canonical(self.core_payload(), compress=False))

    def to_dict(self) -> dict[str, Any]:
        return {**self.core_payload(), "sig_b64": self.sig_b64}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RevocationCheckpoint":
        return cls(
            issuer_id=str(d["issuer_id"]),
            seq=int(d["seq"]),
            iat=int(d["iat"]),
            size=int(d["size"]),
            base_offset=int(d["base_offset"]),
            prev_checkpoint_hash=str(d["prev_checkpoint_hash"]),
            encoding=str(d["encoding"]),
            revoked_count=int(d["revoked_count"]),
            bitstring_sha256=str(d["bitstring_sha256"]),
            payload_b64=str(d["payload_b64"]),
            sig_b64=str(d["sig_b64"]),
        )

    @classmethod
    def compact_from_list(
        cls,
        rl: RevocationList,
        issuer_keypair: KeyPair,
        *,
        prev_checkpoint_hash: str = GENESIS_CHECKPOINT_HASH,
        retired_before_index: int = 0,
        iat: int | None = None,
    ) -> "RevocationCheckpoint":
        """Compact a RevocationList into the smallest signed representation with hash chaining."""
        if rl.issuer_id != issuer_keypair.key_id:
            raise InvalidSignatureError("Issuer keypair does not match RevocationList.issuer_id")
        if retired_before_index < 0 or retired_before_index >= rl.size:
            raise ValueError("retired_before_index out of bounds")
        base_offset = (retired_before_index // 8) * 8

        active_indices: list[int] = []
        for idx in range(base_offset, rl.size):
            if rl.is_revoked(idx):
                active_indices.append(idx)

        raw_bits = _bits_from_indices(set(active_indices), base_offset, rl.size)
        bitstring_digest = sha256_hex(raw_bits)

        cand_bits = compress_payload(raw_bits)
        cand_sparse = _encode_sparse_deltas(active_indices)
        if len(cand_sparse) < len(cand_bits):
            encoding = "rle_sparse_z"
            payload_b64 = b64url_encode(cand_sparse)
        else:
            encoding = "bitstring_z"
            payload_b64 = b64url_encode(cand_bits)

        ts = int(time.time()) if iat is None else int(iat)
        draft = cls(
            issuer_id=rl.issuer_id,
            seq=rl.seq,
            iat=ts,
            size=rl.size,
            base_offset=base_offset,
            prev_checkpoint_hash=prev_checkpoint_hash,
            encoding=encoding,
            revoked_count=len(active_indices),
            bitstring_sha256=bitstring_digest,
            payload_b64=payload_b64,
            sig_b64="",
        )
        sig = sign_bytes(
            issuer_keypair.private_key_raw,
            DOMAIN_REV_CHECKPOINT + encode_canonical(draft.core_payload(), compress=False),
        )
        return cls(
            issuer_id=draft.issuer_id,
            seq=draft.seq,
            iat=draft.iat,
            size=draft.size,
            base_offset=draft.base_offset,
            prev_checkpoint_hash=draft.prev_checkpoint_hash,
            encoding=draft.encoding,
            revoked_count=draft.revoked_count,
            bitstring_sha256=draft.bitstring_sha256,
            payload_b64=draft.payload_b64,
            sig_b64=b64url_encode(sig),
        )

    def verify_and_extract_indices(self, issuer_public_key_raw: bytes) -> set[int]:
        """Verify Ed25519 signature and bitstring digest, returning active revoked indices."""
        if key_id_from_public(issuer_public_key_raw) != self.issuer_id:
            raise InvalidSignatureError("Checkpoint issuer_id does not match public key")
        if self.size <= 0 or self.size % 8 != 0:
            raise AegisCryptoError("Invalid checkpoint bitstring size")
        if self.base_offset < 0 or self.base_offset % 8 != 0 or self.base_offset >= self.size:
            raise AegisCryptoError("Invalid checkpoint base_offset")
        if len(self.prev_checkpoint_hash) != 64:
            raise AegisCryptoError("Malformed prev_checkpoint_hash")

        sig = b64url_decode(self.sig_b64)
        msg = DOMAIN_REV_CHECKPOINT + encode_canonical(self.core_payload(), compress=False)
        if not verify_bytes(issuer_public_key_raw, msg, sig):
            raise InvalidSignatureError("Invalid Ed25519 signature on revocation checkpoint")

        payload = b64url_decode(self.payload_b64)
        if self.encoding == "bitstring_z":
            raw_bits = decompress_payload(payload)
            if len(raw_bits) * 8 != (self.size - self.base_offset):
                raise AegisCryptoError("Decompressed bitstring length mismatch")
            indices = _indices_from_bits(raw_bits, self.base_offset)
        elif self.encoding == "rle_sparse_z":
            indices = _decode_sparse_deltas(payload, min_idx=self.base_offset, max_size=self.size)
            raw_bits = _bits_from_indices(indices, self.base_offset, self.size)
        else:
            raise AegisCryptoError(f"Unsupported checkpoint encoding: {self.encoding!r}")

        if len(indices) != self.revoked_count:
            raise AegisCryptoError("revoked_count mismatch against decoded indices")
        if sha256_hex(raw_bits) != self.bitstring_sha256:
            raise AegisCryptoError("bitstring_sha256 integrity mismatch")
        return indices


class RevocationChainVerifier:
    """Enforces sequential hash-chain continuity, anti-rollback, and monotonic revocation state."""

    def __init__(self) -> None:
        # issuer_id -> state dict
        self._state: dict[str, dict[str, Any]] = {}

    def apply_checkpoint(
        self,
        checkpoint: RevocationCheckpoint,
        issuer_public_key_raw: bytes,
    ) -> dict[str, Any]:
        """Verify and pin a newer revocation checkpoint, rejecting rollbacks or silent un-revocations."""
        indices = checkpoint.verify_and_extract_indices(issuer_public_key_raw)
        prev = self._state.get(checkpoint.issuer_id)

        if prev is None:
            if checkpoint.seq < 1:
                raise RevocationRollbackError("Initial checkpoint seq must be >= 1")
            if checkpoint.seq == 1 and checkpoint.prev_checkpoint_hash != GENESIS_CHECKPOINT_HASH:
                raise RevocationRollbackError("Genesis checkpoint seq=1 must use zero prev_checkpoint_hash")
        else:
            if checkpoint.seq <= prev["seq"]:
                raise RevocationRollbackError(
                    f"Revocation seq rollback rejected: incoming {checkpoint.seq} <= pinned {prev['seq']}"
                )
            if checkpoint.iat < prev["iat"]:
                raise RevocationRollbackError(
                    f"Revocation timestamp regression: {checkpoint.iat} < {prev['iat']}"
                )
            if checkpoint.base_offset < prev["base_offset"]:
                raise RevocationRollbackError(
                    f"Compaction base_offset rollback: {checkpoint.base_offset} < {prev['base_offset']}"
                )
            if checkpoint.prev_checkpoint_hash != prev["checkpoint_hash"]:
                raise RevocationRollbackError(
                    "Broken revocation checkpoint hash-chain (prev_checkpoint_hash mismatch)"
                )
            # Monotonicity: no previously revoked index >= new base_offset may disappear
            pinned_still_active = {idx for idx in prev["revoked_indices"] if idx >= checkpoint.base_offset}
            missing = pinned_still_active - indices
            if missing:
                raise RevocationRollbackError(
                    f"Silent un-revocation detected for indices: {sorted(missing)[:5]}"
                )

        cp_hash = checkpoint.checkpoint_hash()
        state = {
            "seq": checkpoint.seq,
            "iat": checkpoint.iat,
            "size": checkpoint.size,
            "base_offset": checkpoint.base_offset,
            "checkpoint_hash": cp_hash,
            "encoding": checkpoint.encoding,
            "revoked_indices": indices,
        }
        self._state[checkpoint.issuer_id] = state
        return state

    def check_status(self, issuer_id: str, index: int) -> str:
        """Return 'REVOKED', 'ACTIVE', or 'RETIRED_COMPACTED' for a pinned issuer."""
        state = self._state.get(issuer_id)
        if state is None:
            raise AegisCryptoError(f"No pinned revocation checkpoint for issuer {issuer_id!r}")
        if index < 0 or index >= state["size"]:
            raise ValueError(f"Revocation index {index} out of range [0, {state['size']})")
        if index < state["base_offset"]:
            return "RETIRED_COMPACTED"
        return "REVOKED" if index in state["revoked_indices"] else "ACTIVE"

    def is_revoked_strict(self, issuer_id: str, index: int) -> bool:
        """Return True if revoked, False if active, and raise RetiredIndexError if compacted away."""
        status = self.check_status(issuer_id, index)
        if status == "RETIRED_COMPACTED":
            raise RetiredIndexError(
                f"Index {index} is below compacted base_offset for issuer {issuer_id}; credential epoch retired"
            )
        return status == "REVOKED"
