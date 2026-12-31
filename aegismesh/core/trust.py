"""Sovereign Ed25519 Dual-Signed Key Rotation & Monotonic Trust Registry (v0.2.0)."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from aegismesh.core.codec import encode_canonical
from aegismesh.core.crypto import (
    AegisCryptoError,
    KeyPair,
    sign_bytes,
    verify_bytes,
)

DOMAIN_ROTATE_OLD = b"AEGIS-ROTATE-V1-OLD\x00"
DOMAIN_ROTATE_NEW = b"AEGIS-ROTATE-V1-NEW\x00"
DOMAIN_REGISTRY = b"AEGIS-REGISTRY-V1\x00"

ED25519_PUBKEY_LEN = 32
ED25519_SIG_LEN = 64


class TrustError(AegisCryptoError):
    """Base error for key rotation and trust registry operations."""


class KeyRotationError(TrustError):
    """Raised when a key rotation certificate fails dual-signature or continuity checks."""


class RegistryRollbackError(TrustError):
    """Raised when a trust registry snapshot violates monotonic versioning."""


def _validate_rotation_fields(
    peer_id: str,
    seq: int,
    old_pub: bytes,
    new_pub: bytes,
    issued_ts: int,
    effective_ts: int,
) -> None:
    if not peer_id or not isinstance(peer_id, str):
        raise KeyRotationError("peer_id must be a non-empty string")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 1:
        raise KeyRotationError("seq must be a positive integer")
    if len(old_pub) != ED25519_PUBKEY_LEN or len(new_pub) != ED25519_PUBKEY_LEN:
        raise KeyRotationError("Ed25519 public keys must be 32 bytes")
    if old_pub == new_pub:
        raise KeyRotationError("old_pubkey and new_pubkey must differ")
    if effective_ts < issued_ts:
        raise KeyRotationError("effective_ts cannot precede issued_ts")


@dataclass(frozen=True)
class KeyRotationCert:
    """Dual-signed Ed25519 key rotation certificate (old-key auth + new-key PoP)."""

    peer_id: str
    seq: int
    old_pubkey: bytes
    new_pubkey: bytes
    issued_ts: int
    effective_ts: int
    reason: str
    old_sig: bytes
    new_sig: bytes

    def signing_payload(self) -> dict[str, Any]:
        return {
            "peer_id": self.peer_id,
            "seq": self.seq,
            "old_pubkey": self.old_pubkey,
            "new_pubkey": self.new_pubkey,
            "issued_ts": self.issued_ts,
            "effective_ts": self.effective_ts,
            "reason": self.reason,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.signing_payload(),
            "old_sig": self.old_sig,
            "new_sig": self.new_sig,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "KeyRotationCert":
        return cls(
            peer_id=str(d["peer_id"]),
            seq=int(d["seq"]),
            old_pubkey=bytes(d["old_pubkey"]),
            new_pubkey=bytes(d["new_pubkey"]),
            issued_ts=int(d["issued_ts"]),
            effective_ts=int(d["effective_ts"]),
            reason=str(d["reason"]),
            old_sig=bytes(d["old_sig"]),
            new_sig=bytes(d["new_sig"]),
        )

    @classmethod
    def create(
        cls,
        *,
        peer_id: str,
        seq: int,
        old_keypair: KeyPair,
        new_keypair: KeyPair,
        issued_ts: int | None = None,
        effective_ts: int | None = None,
        reason: str = "scheduled",
    ) -> "KeyRotationCert":
        now = int(time.time()) if issued_ts is None else int(issued_ts)
        eff = now if effective_ts is None else int(effective_ts)
        _validate_rotation_fields(
            peer_id,
            seq,
            old_keypair.public_key_raw,
            new_keypair.public_key_raw,
            now,
            eff,
        )
        payload = {
            "peer_id": peer_id,
            "seq": seq,
            "old_pubkey": old_keypair.public_key_raw,
            "new_pubkey": new_keypair.public_key_raw,
            "issued_ts": now,
            "effective_ts": eff,
            "reason": reason,
        }
        canonical = encode_canonical(payload, compress=False)
        old_sig = sign_bytes(old_keypair.private_key_raw, DOMAIN_ROTATE_OLD + canonical)
        new_sig = sign_bytes(new_keypair.private_key_raw, DOMAIN_ROTATE_NEW + canonical)
        return cls(
            peer_id=peer_id,
            seq=seq,
            old_pubkey=old_keypair.public_key_raw,
            new_pubkey=new_keypair.public_key_raw,
            issued_ts=now,
            effective_ts=eff,
            reason=reason,
            old_sig=old_sig,
            new_sig=new_sig,
        )

    def verify(self, *, expected_old_pubkey: bytes | None = None, min_seq: int = 1) -> None:
        _validate_rotation_fields(
            self.peer_id,
            self.seq,
            self.old_pubkey,
            self.new_pubkey,
            self.issued_ts,
            self.effective_ts,
        )
        if self.seq < min_seq:
            raise KeyRotationError(f"Rotation seq {self.seq} < required {min_seq}")
        if expected_old_pubkey is not None and self.old_pubkey != expected_old_pubkey:
            raise KeyRotationError("Rotation old_pubkey does not match currently pinned key")
        if len(self.old_sig) != ED25519_SIG_LEN:
            raise KeyRotationError("Missing or malformed old key signature")
        if len(self.new_sig) != ED25519_SIG_LEN:
            raise KeyRotationError("Missing or malformed new key proof-of-possession signature")

        canonical = encode_canonical(self.signing_payload(), compress=False)
        if not verify_bytes(self.old_pubkey, DOMAIN_ROTATE_OLD + canonical, self.old_sig):
            raise KeyRotationError("Invalid old key authorization signature")
        if not verify_bytes(self.new_pubkey, DOMAIN_ROTATE_NEW + canonical, self.new_sig):
            raise KeyRotationError("Invalid new key proof-of-possession signature")


@dataclass(frozen=True)
class TrustRegistrySnapshot:
    """Authority-signed Trust Registry snapshot with monotonic versioning."""

    version: int
    issued_ts: int
    authority_pubkey: bytes
    peers: dict[str, bytes]
    rotations: tuple[KeyRotationCert, ...] = field(default_factory=tuple)
    signature: bytes = b""

    def signing_payload(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "issued_ts": self.issued_ts,
            "authority_pubkey": self.authority_pubkey,
            "peers": dict(self.peers),
            "rotations": [r.to_dict() for r in self.rotations],
        }

    @classmethod
    def create(
        cls,
        *,
        version: int,
        authority_keypair: KeyPair,
        peers: dict[str, bytes],
        rotations: tuple[KeyRotationCert, ...] = (),
        issued_ts: int | None = None,
    ) -> "TrustRegistrySnapshot":
        if version < 1:
            raise TrustError("Registry version must be >= 1")
        for pid, pk in peers.items():
            if not pid or len(pk) != ED25519_PUBKEY_LEN:
                raise TrustError(f"Invalid peer public key for {pid!r}")
        now = int(time.time()) if issued_ts is None else int(issued_ts)
        snap = cls(
            version=version,
            issued_ts=now,
            authority_pubkey=authority_keypair.public_key_raw,
            peers=dict(peers),
            rotations=tuple(rotations),
            signature=b"",
        )
        sig = sign_bytes(
            authority_keypair.private_key_raw,
            DOMAIN_REGISTRY + encode_canonical(snap.signing_payload(), compress=False),
        )
        return cls(
            version=snap.version,
            issued_ts=snap.issued_ts,
            authority_pubkey=snap.authority_pubkey,
            peers=snap.peers,
            rotations=snap.rotations,
            signature=sig,
        )

    def verify(self, trusted_authority_pubkey: bytes) -> None:
        if self.authority_pubkey != trusted_authority_pubkey:
            raise TrustError("Snapshot authority_pubkey mismatch")
        if self.version < 1:
            raise TrustError("Registry version must be >= 1")
        for pid, pk in self.peers.items():
            if not pid or len(pk) != ED25519_PUBKEY_LEN:
                raise TrustError(f"Invalid peer public key for {pid!r}")
        msg = DOMAIN_REGISTRY + encode_canonical(self.signing_payload(), compress=False)
        if not verify_bytes(self.authority_pubkey, msg, self.signature):
            raise TrustError("Invalid authority Ed25519 signature on Trust Registry snapshot")
        for rot in self.rotations:
            rot.verify()


class TrustRegistryStore:
    """Monotonic Trust Registry enforcing dual-signed key rotation continuity."""

    def __init__(self, authority_pubkey: bytes) -> None:
        if len(authority_pubkey) != ED25519_PUBKEY_LEN:
            raise TrustError("authority_pubkey must be 32 bytes")
        self.authority_pubkey = authority_pubkey
        self.version: int = 0
        self.last_issued_ts: int = 0
        self.peers: dict[str, bytes] = {}
        self.rotation_seq: dict[str, int] = {}

    def apply_rotation(self, cert: KeyRotationCert) -> None:
        """Apply a standalone dual-signed key rotation for a pinned peer."""
        current_pk = self.peers.get(cert.peer_id)
        if current_pk is None:
            raise KeyRotationError(f"Cannot rotate unknown peer {cert.peer_id!r}")
        min_seq = self.rotation_seq.get(cert.peer_id, 0) + 1
        cert.verify(expected_old_pubkey=current_pk, min_seq=min_seq)
        self.peers[cert.peer_id] = cert.new_pubkey
        self.rotation_seq[cert.peer_id] = cert.seq

    def apply_snapshot(self, snapshot: TrustRegistrySnapshot) -> None:
        snapshot.verify(self.authority_pubkey)
        if snapshot.version <= self.version:
            raise RegistryRollbackError(
                f"Registry rollback rejected: snapshot version {snapshot.version} <= current {self.version}"
            )
        if snapshot.issued_ts < self.last_issued_ts:
            raise RegistryRollbackError(
                f"Registry timestamp regression: {snapshot.issued_ts} < {self.last_issued_ts}"
            )
        next_seqs = dict(self.rotation_seq)
        for rot in snapshot.rotations:
            current_pk = self.peers.get(rot.peer_id)
            min_seq = next_seqs.get(rot.peer_id, 0) + 1
            rot.verify(expected_old_pubkey=current_pk, min_seq=min_seq)
            if snapshot.peers.get(rot.peer_id) != rot.new_pubkey:
                raise KeyRotationError(f"Snapshot peer key mismatch after rotation for {rot.peer_id!r}")
            next_seqs[rot.peer_id] = rot.seq

        self.version = snapshot.version
        self.last_issued_ts = snapshot.issued_ts
        self.peers = dict(snapshot.peers)
        self.rotation_seq = next_seqs
