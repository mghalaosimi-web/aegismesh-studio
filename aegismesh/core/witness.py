"""Threshold Witness Co-Signing (t-of-n) for Merkle STH Checkpoints & Anti-Rollback Guards."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from aegismesh.core.codec import encode_canonical
from aegismesh.core.crypto import (
    AegisCryptoError,
    KeyPair,
    b64url_decode,
    b64url_encode,
    sign_bytes,
    verify_bytes,
)
from aegismesh.core.merkle import verify_consistency_proof

DOMAIN_STH = b"AEGIS-STH-V1\x00"
DOMAIN_WITNESS_COSIG = b"AEGIS-WITNESS-COSIG-V1\x00"


class WitnessError(AegisCryptoError):
    """Base error for witness quorum and checkpoint verification."""


class QuorumError(WitnessError):
    """Raised when unique valid witness signatures fall below threshold t."""


class EquivocationError(WitnessError):
    """Raised when a split-view / conflicting Merkle root is observed for the same tree_size."""

    def __init__(self, message: str, evidence: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.evidence = evidence or {}


class ConsistencyProofError(WitnessError):
    """Raised when a peer's newer STH fails RFC 6962 consistency verification."""


@dataclass(frozen=True)
class SignedTreeHead:
    """Merkle Tree Head checkpoint signed by log origin and co-signed by t-of-n witnesses."""

    log_id: str
    tree_size: int
    merkle_root: str
    timestamp: int
    origin_sig_b64: str
    witness_sigs: dict[str, str] = field(default_factory=dict)  # witness_id -> b64url sig

    def core_payload(self) -> dict[str, Any]:
        return {
            "log_id": self.log_id,
            "tree_size": self.tree_size,
            "merkle_root": self.merkle_root,
            "timestamp": self.timestamp,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.core_payload(),
            "origin_sig_b64": self.origin_sig_b64,
            "witness_sigs": dict(self.witness_sigs),
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SignedTreeHead":
        return cls(
            log_id=str(d["log_id"]),
            tree_size=int(d["tree_size"]),
            merkle_root=str(d["merkle_root"]),
            timestamp=int(d["timestamp"]),
            origin_sig_b64=str(d["origin_sig_b64"]),
            witness_sigs=dict(d.get("witness_sigs", {})),
        )

    @classmethod
    def create(
        cls,
        *,
        log_id: str,
        tree_size: int,
        merkle_root: str,
        origin_keypair: KeyPair,
        timestamp: int | None = None,
    ) -> "SignedTreeHead":
        ts = int(time.time()) if timestamp is None else int(timestamp)
        core = {
            "log_id": log_id,
            "tree_size": int(tree_size),
            "merkle_root": str(merkle_root),
            "timestamp": ts,
        }
        sig = sign_bytes(origin_keypair.private_key_raw, DOMAIN_STH + encode_canonical(core))
        return cls(
            log_id=log_id,
            tree_size=int(tree_size),
            merkle_root=str(merkle_root),
            timestamp=ts,
            origin_sig_b64=b64url_encode(sig),
            witness_sigs={},
        )

    def with_witness_sig(self, witness_id: str, sig_b64: str) -> "SignedTreeHead":
        merged = dict(self.witness_sigs)
        merged[witness_id] = sig_b64
        return SignedTreeHead(
            log_id=self.log_id,
            tree_size=self.tree_size,
            merkle_root=self.merkle_root,
            timestamp=self.timestamp,
            origin_sig_b64=self.origin_sig_b64,
            witness_sigs=merged,
        )


class WitnessNode:
    """Honest witness that refuses to co-sign equivocating roots at the same tree_size."""

    def __init__(self, keypair: KeyPair) -> None:
        self.keypair = keypair
        self.witness_id = keypair.key_id
        # log_id -> {tree_size: merkle_root}
        self._observed: dict[str, dict[int, str]] = {}

    def cosign(
        self,
        sth: SignedTreeHead,
        origin_public_key_raw: bytes,
        consistency_proof: list[str] | None = None,
    ) -> tuple[str, str]:
        """Verify origin signature, check for split-view equivocation, and return (witness_id, sig_b64)."""
        core_bytes = encode_canonical(sth.core_payload())
        if not verify_bytes(
            origin_public_key_raw,
            DOMAIN_STH + core_bytes,
            b64url_decode(sth.origin_sig_b64),
        ):
            raise WitnessError("Invalid origin Ed25519 signature on STH")

        seen = self._observed.setdefault(sth.log_id, {})
        if sth.tree_size in seen and seen[sth.tree_size] != sth.merkle_root:
            raise EquivocationError(
                f"Split-view equivocation detected for log {sth.log_id} at tree_size={sth.tree_size}",
                evidence={
                    "log_id": sth.log_id,
                    "tree_size": sth.tree_size,
                    "known_root": seen[sth.tree_size],
                    "conflicting_root": sth.merkle_root,
                },
            )

        # If witness has seen an earlier smaller checkpoint, require valid consistency proof when provided
        smaller = [s for s in seen if s < sth.tree_size]
        if smaller and consistency_proof is not None:
            prev_size = max(smaller)
            prev_root = seen[prev_size]
            if not verify_consistency_proof(
                prev_size, sth.tree_size, prev_root, sth.merkle_root, consistency_proof
            ):
                raise ConsistencyProofError(
                    f"STH failed consistency proof from size {prev_size} to {sth.tree_size}"
                )

        seen[sth.tree_size] = sth.merkle_root
        sig = sign_bytes(self.keypair.private_key_raw, DOMAIN_WITNESS_COSIG + core_bytes)
        return self.witness_id, b64url_encode(sig)


def verify_sth_quorum(
    sth: SignedTreeHead,
    origin_public_key_raw: bytes,
    witness_pubkeys: dict[str, bytes],
    threshold: int,
    *,
    previous_sth: SignedTreeHead | None = None,
    consistency_proof: list[str] | None = None,
) -> int:
    """Verify origin sig, t-of-n unique trusted witness cosigs, and optional consistency extension."""
    if threshold < 1:
        raise QuorumError("Quorum threshold t must be >= 1")
    core_bytes = encode_canonical(sth.core_payload())

    if not verify_bytes(
        origin_public_key_raw,
        DOMAIN_STH + core_bytes,
        b64url_decode(sth.origin_sig_b64),
    ):
        raise WitnessError("Invalid origin signature on STH")

    valid_witnesses: set[str] = set()
    for w_id, sig_b64 in sth.witness_sigs.items():
        pub = witness_pubkeys.get(w_id)
        if pub is None:
            continue
        try:
            sig = b64url_decode(sig_b64)
        except AegisCryptoError:
            continue
        if verify_bytes(pub, DOMAIN_WITNESS_COSIG + core_bytes, sig):
            valid_witnesses.add(w_id)

    if len(valid_witnesses) < threshold:
        raise QuorumError(
            f"Insufficient unique valid witness signatures: got {len(valid_witnesses)}, need {threshold}"
        )

    if previous_sth is not None:
        if sth.tree_size == previous_sth.tree_size:
            if sth.merkle_root != previous_sth.merkle_root:
                raise EquivocationError(
                    f"Equivocation: conflicting roots at tree_size={sth.tree_size}",
                    evidence={
                        "tree_size": sth.tree_size,
                        "root_a": previous_sth.merkle_root,
                        "root_b": sth.merkle_root,
                    },
                )
        elif sth.tree_size > previous_sth.tree_size:
            if consistency_proof is None or not verify_consistency_proof(
                previous_sth.tree_size,
                sth.tree_size,
                previous_sth.merkle_root,
                sth.merkle_root,
                consistency_proof,
            ):
                raise ConsistencyProofError(
                    f"Consistency proof failed between size {previous_sth.tree_size} and {sth.tree_size}"
                )
        else:
            raise ConsistencyProofError(
                f"STH rollback rejected: incoming tree_size {sth.tree_size} < pinned {previous_sth.tree_size}"
            )

    return len(valid_witnesses)
