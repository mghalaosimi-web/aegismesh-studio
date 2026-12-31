"""Multi-Hop Air-Gapped Relay Wrapper for .aegispack Sneakernet Bundles."""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass
from typing import Any

from aegismesh.core.bundle import (
    BundleError,
    BundleManifest,
    pack_bundle,
    verify_and_unpack_bundle,
)
from aegismesh.core.crypto import (
    KeyPair,
    b64url_decode,
    b64url_encode,
    canonical_json,
    sign_bytes,
    verify_bytes,
)

RELAY_MAGIC = b"AEGR"
RELAY_VERSION = 1
DOMAIN_RELAY_ROUTE = b"AEGIS-RELAY-ROUTE-V1\x00"
DOMAIN_RELAY_HOP = b"AEGIS-RELAY-HOP-V1\x00"
GENESIS_HOP_HASH = "0" * 64
HARD_MAX_HOPS = 16


class RelayError(BundleError):
    """Base error for multi-hop .aegispack relay transport."""


class RelayLoopError(RelayError):
    """Raised when a relay node attempts to forward a bundle it already handled."""


class RelayHopLimitError(RelayError):
    """Raised when a bundle reaches or exceeds its maximum hop count."""


class RelayPolicyError(RelayError):
    """Raised when a relay node is not authorized by the origin's route policy."""


class RelayIntegrityError(RelayError):
    """Raised when the route header, hop custody chain, or signature is tampered."""


@dataclass(frozen=True)
class RelayRoute:
    """Origin-signed multi-hop routing policy bound to an immutable .aegispack digest."""

    origin_node_id: str
    destination_node_id: str
    bundle_sha256: str
    max_hops: int
    allowed_relays: tuple[str, ...]
    created_at_ms: int
    origin_sig_b64: str

    def core_payload(self) -> dict[str, Any]:
        return {
            "origin_node_id": self.origin_node_id,
            "destination_node_id": self.destination_node_id,
            "bundle_sha256": self.bundle_sha256,
            "max_hops": self.max_hops,
            "allowed_relays": list(self.allowed_relays),
            "created_at_ms": self.created_at_ms,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.core_payload(), "origin_sig_b64": self.origin_sig_b64}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RelayRoute":
        return cls(
            origin_node_id=str(d["origin_node_id"]),
            destination_node_id=str(d["destination_node_id"]),
            bundle_sha256=str(d["bundle_sha256"]),
            max_hops=int(d["max_hops"]),
            allowed_relays=tuple(str(x) for x in d.get("allowed_relays", [])),
            created_at_ms=int(d["created_at_ms"]),
            origin_sig_b64=str(d["origin_sig_b64"]),
        )


@dataclass(frozen=True)
class RelayHopAttestation:
    """Signed custody attestation appended by each intermediate relay node."""

    hop_index: int
    relay_node_id: str
    next_hop_hint: str
    received_at_ms: int
    bundle_sha256: str
    prev_hop_sha256: str
    sig_b64: str

    def core_payload(self) -> dict[str, Any]:
        return {
            "hop_index": self.hop_index,
            "relay_node_id": self.relay_node_id,
            "next_hop_hint": self.next_hop_hint,
            "received_at_ms": self.received_at_ms,
            "bundle_sha256": self.bundle_sha256,
            "prev_hop_sha256": self.prev_hop_sha256,
        }

    def hop_hash(self) -> str:
        return hashlib.sha256(DOMAIN_RELAY_HOP + canonical_json(self.core_payload())).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {**self.core_payload(), "sig_b64": self.sig_b64}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "RelayHopAttestation":
        return cls(
            hop_index=int(d["hop_index"]),
            relay_node_id=str(d["relay_node_id"]),
            next_hop_hint=str(d["next_hop_hint"]),
            received_at_ms=int(d["received_at_ms"]),
            bundle_sha256=str(d["bundle_sha256"]),
            prev_hop_sha256=str(d["prev_hop_sha256"]),
            sig_b64=str(d["sig_b64"]),
        )


def pack_relay_bundle(
    *,
    issuer_keypair: KeyPair,
    destination_node_id: str,
    envelopes: list[dict[str, Any]] | None = None,
    revocation_deltas: list[dict[str, Any]] | None = None,
    key_rotation_certs: list[dict[str, Any]] | None = None,
    sth_checkpoints: list[dict[str, Any]] | None = None,
    max_hops: int = 8,
    allowed_relays: list[str] | None = None,
    bundle_seq: int = 1,
    ttl_seconds: int = 7 * 86400,
    now_ms: int | None = None,
) -> bytes:
    """Create a multi-hop relayable .aegispack container bound to an origin-signed RelayRoute."""
    if max_hops < 1 or max_hops > HARD_MAX_HOPS:
        raise RelayError(f"max_hops must be within [1, {HARD_MAX_HOPS}]")
    ts = int(time.time() * 1000) if now_ms is None else int(now_ms)
    inner_bundle = pack_bundle(
        issuer_keypair=issuer_keypair,
        envelopes=envelopes,
        revocation_deltas=revocation_deltas,
        key_rotation_certs=key_rotation_certs,
        sth_checkpoints=sth_checkpoints,
        bundle_seq=bundle_seq,
        ttl_seconds=ttl_seconds,
        now_ms=ts,
    )
    bundle_sha = hashlib.sha256(inner_bundle).hexdigest()
    route_core = {
        "origin_node_id": issuer_keypair.key_id,
        "destination_node_id": destination_node_id,
        "bundle_sha256": bundle_sha,
        "max_hops": int(max_hops),
        "allowed_relays": list(allowed_relays or []),
        "created_at_ms": ts,
    }
    sig = sign_bytes(issuer_keypair.private_key_raw, DOMAIN_RELAY_ROUTE + canonical_json(route_core))
    route = RelayRoute(
        origin_node_id=issuer_keypair.key_id,
        destination_node_id=destination_node_id,
        bundle_sha256=bundle_sha,
        max_hops=int(max_hops),
        allowed_relays=tuple(allowed_relays or []),
        created_at_ms=ts,
        origin_sig_b64=b64url_encode(sig),
    )
    container = {
        "version": RELAY_VERSION,
        "route": route.to_dict(),
        "hops": [],
        "inner_bundle_b64": b64url_encode(inner_bundle),
    }
    return RELAY_MAGIC + canonical_json(container)


def _parse_relay_container(raw: bytes) -> tuple[RelayRoute, list[RelayHopAttestation], bytes]:
    if not isinstance(raw, (bytes, bytearray)) or not raw.startswith(RELAY_MAGIC):
        raise RelayIntegrityError("Invalid multi-hop relay magic header")
    try:
        obj = json.loads(raw[len(RELAY_MAGIC) :].decode("utf-8"))
    except Exception as exc:
        raise RelayIntegrityError(f"Corrupt relay container JSON: {exc}") from exc
    if int(obj.get("version", 0)) != RELAY_VERSION:
        raise RelayIntegrityError(f"Unsupported relay version: {obj.get('version')}")
    route = RelayRoute.from_dict(obj["route"])
    hops = [RelayHopAttestation.from_dict(h) for h in obj.get("hops", [])]
    inner_bundle = b64url_decode(str(obj["inner_bundle_b64"]))
    if hashlib.sha256(inner_bundle).hexdigest() != route.bundle_sha256:
        raise RelayIntegrityError("Inner .aegispack SHA-256 mismatch against relay route")
    return route, hops, inner_bundle


def _verify_route_and_hops(
    route: RelayRoute,
    hops: list[RelayHopAttestation],
    trusted_nodes: dict[str, bytes],
) -> set[str]:
    origin_pub = trusted_nodes.get(route.origin_node_id)
    if origin_pub is None:
        raise RelayIntegrityError(f"Untrusted relay origin: {route.origin_node_id!r}")
    if not verify_bytes(
        origin_pub,
        DOMAIN_RELAY_ROUTE + canonical_json(route.core_payload()),
        b64url_decode(route.origin_sig_b64),
    ):
        raise RelayIntegrityError("Invalid origin Ed25519 signature on RelayRoute")

    if route.max_hops < 1 or route.max_hops > HARD_MAX_HOPS:
        raise RelayHopLimitError("RelayRoute max_hops out of bounds")
    if len(hops) > route.max_hops:
        raise RelayHopLimitError(f"Hop count {len(hops)} exceeds max_hops {route.max_hops}")

    visited: set[str] = {route.origin_node_id}
    expected_prev_hash = GENESIS_HOP_HASH
    prev_ts = route.created_at_ms

    for idx, hop in enumerate(hops, start=1):
        if hop.hop_index != idx:
            raise RelayIntegrityError(f"Non-sequential hop_index {hop.hop_index}; expected {idx}")
        if hop.bundle_sha256 != route.bundle_sha256:
            raise RelayIntegrityError("Hop bundle_sha256 mismatch")
        if hop.prev_hop_sha256 != expected_prev_hash:
            raise RelayIntegrityError(f"Broken relay custody chain at hop {idx}")
        if hop.received_at_ms < prev_ts:
            raise RelayIntegrityError(f"Hop timestamp regression at hop {idx}")
        if hop.relay_node_id in visited:
            raise RelayLoopError(f"Routing loop detected: {hop.relay_node_id!r} already visited")
        if route.allowed_relays and hop.relay_node_id not in route.allowed_relays:
            raise RelayPolicyError(f"Unauthorized relay node: {hop.relay_node_id!r}")

        relay_pub = trusted_nodes.get(hop.relay_node_id)
        if relay_pub is None:
            raise RelayIntegrityError(f"Untrusted relay node: {hop.relay_node_id!r}")
        if not verify_bytes(
            relay_pub,
            DOMAIN_RELAY_HOP + canonical_json(hop.core_payload()),
            b64url_decode(hop.sig_b64),
        ):
            raise RelayIntegrityError(f"Invalid Ed25519 signature on relay hop {idx}")

        visited.add(hop.relay_node_id)
        expected_prev_hash = hop.hop_hash()
        prev_ts = hop.received_at_ms

    return visited


def relay_forward_bundle(
    raw_relay_bundle: bytes,
    *,
    relay_keypair: KeyPair,
    trusted_nodes: dict[str, bytes],
    next_hop_hint: str,
    now_ms: int | None = None,
) -> bytes:
    """Verify existing custody chain and append a signed relay hop attestation."""
    route, hops, inner_bundle = _parse_relay_container(raw_relay_bundle)
    visited = _verify_route_and_hops(route, hops, trusted_nodes)

    if relay_keypair.key_id in visited:
        raise RelayLoopError(f"Relay node {relay_keypair.key_id!r} already handled this bundle")
    if len(hops) >= route.max_hops:
        raise RelayHopLimitError(f"Cannot forward: hop limit {route.max_hops} reached")
    if route.allowed_relays and relay_keypair.key_id not in route.allowed_relays:
        raise RelayPolicyError(f"Relay node {relay_keypair.key_id!r} not in allowed_relays")

    prev_hash = hops[-1].hop_hash() if hops else GENESIS_HOP_HASH
    prev_ts = hops[-1].received_at_ms if hops else route.created_at_ms
    ts = max(int(time.time() * 1000), prev_ts) if now_ms is None else int(now_ms)
    if ts < prev_ts:
        raise RelayIntegrityError("Forwarding timestamp precedes previous custody timestamp")

    hop_core = {
        "hop_index": len(hops) + 1,
        "relay_node_id": relay_keypair.key_id,
        "next_hop_hint": next_hop_hint,
        "received_at_ms": ts,
        "bundle_sha256": route.bundle_sha256,
        "prev_hop_sha256": prev_hash,
    }
    sig = sign_bytes(relay_keypair.private_key_raw, DOMAIN_RELAY_HOP + canonical_json(hop_core))
    new_hop = RelayHopAttestation(
        hop_index=len(hops) + 1,
        relay_node_id=relay_keypair.key_id,
        next_hop_hint=next_hop_hint,
        received_at_ms=ts,
        bundle_sha256=route.bundle_sha256,
        prev_hop_sha256=prev_hash,
        sig_b64=b64url_encode(sig),
    )
    container = {
        "version": RELAY_VERSION,
        "route": route.to_dict(),
        "hops": [h.to_dict() for h in hops] + [new_hop.to_dict()],
        "inner_bundle_b64": b64url_encode(inner_bundle),
    }
    return RELAY_MAGIC + canonical_json(container)


def verify_relay_bundle(
    raw_relay_bundle: bytes,
    trusted_nodes: dict[str, bytes],
    *,
    expected_destination: str | None = None,
    now_ms: int | None = None,
) -> tuple[RelayRoute, list[RelayHopAttestation], BundleManifest, dict[str, Any]]:
    """Verify full multi-hop custody chain and unpack the inner signed .aegispack bundle."""
    route, hops, inner_bundle = _parse_relay_container(raw_relay_bundle)
    _verify_route_and_hops(route, hops, trusted_nodes)
    if expected_destination is not None and route.destination_node_id != expected_destination:
        raise RelayPolicyError(
            f"Bundle destination {route.destination_node_id!r} != expected {expected_destination!r}"
        )
    manifest, payload = verify_and_unpack_bundle(inner_bundle, trusted_nodes, now_ms=now_ms)
    return route, hops, manifest, payload
