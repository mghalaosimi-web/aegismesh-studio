"""Wave 4 (T24): 5-Node Asymmetric Blackout & Multi-Hop .aegispack Mesh Convergence Simulation."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from aegismesh.core.bundle import BundleReplayError
from aegismesh.core.crypto import canonical_json, generate_keypair
from aegismesh.core.merkle import MerkleTree
from aegismesh.core.queue import StoreAndForwardQueue
from aegismesh.core.relay_bundle import (
    pack_relay_bundle,
    relay_forward_bundle,
    verify_relay_bundle,
)


def _ingest_bundle_into_node(
    queue: StoreAndForwardQueue,
    raw_relay: bytes,
    trusted_nodes: dict[str, bytes],
    *,
    expected_destination: str,
    now_ms: int,
) -> int:
    """Verify multi-hop AEGR bundle, enforce anti-replay, and append audit entries."""
    _route, _hops, manifest, payload = verify_relay_bundle(
        raw_relay,
        trusted_nodes,
        expected_destination=expected_destination,
        now_ms=now_ms,
    )
    file_sha = hashlib.sha256(raw_relay).hexdigest()
    queue.record_bundle_import(manifest.bundle_id, manifest.issuer_node_id, file_sha)
    added = 0
    for env in payload.get("envelopes", []):
        event_id = str(env["event_id"])
        _, _, inserted = queue.append_audit_entry(event_id, canonical_json(env))
        if inserted:
            added += 1
    return added


def _compute_canonical_merkle_root(queue: StoreAndForwardQueue) -> str:
    """Build deterministic Merkle root over all locally persisted audit events sorted by event_id."""
    entries = queue.get_all_audit_entries()
    sorted_entries = sorted(entries, key=lambda e: e["event_id"])
    tree = MerkleTree()
    for e in sorted_entries:
        tree.append(e["entry_json"].encode("utf-8"))
    return tree.root_hex()


def test_t24_five_node_asymmetric_blackout_converges_to_identical_merkle_root(tmp_path: Path) -> None:
    # 5 sovereign nodes: A, B, C (regional hub), D, E (deep offline)
    names = ["A", "B", "C", "D", "E"]
    keys = {name: generate_keypair() for name in names}
    trusted = {kp.key_id: kp.public_key_raw for kp in keys.values()}
    queues = {name: StoreAndForwardQueue(tmp_path / f"node_{name}.db") for name in names}

    base_ts = 1_798_700_000_000

    try:
        # Phase 1: Asymmetric blackout — each node emits 4 local audit events independently (20 total)
        node_events: dict[str, list[dict[str, object]]] = {}
        for name in names:
            evts = [
                {
                    "event_id": f"evt-{name}-{i:02d}",
                    "origin": keys[name].key_id,
                    "seq": i,
                    "payload": f"credential-issuance-{name}-{i}",
                }
                for i in range(4)
            ]
            node_events[name] = evts
            for ev in evts:
                queues[name].append_audit_entry(str(ev["event_id"]), canonical_json(ev))

        # Phase 2: Multi-hop sneakernet AEGR propagation
        # Route 1: A -> B -> C (delivers A's events to C; B also caches A's events)
        a_to_c = pack_relay_bundle(
            issuer_keypair=keys["A"],
            destination_node_id=keys["C"].key_id,
            envelopes=node_events["A"],
            max_hops=3,
            allowed_relays=[keys["B"].key_id],
            bundle_seq=1,
            now_ms=base_ts,
        )
        a_via_b_to_c = relay_forward_bundle(
            a_to_c,
            relay_keypair=keys["B"],
            trusted_nodes=trusted,
            next_hop_hint=keys["C"].key_id,
            now_ms=base_ts + 1000,
        )
        assert (
            _ingest_bundle_into_node(
                queues["C"], a_via_b_to_c, trusted, expected_destination=keys["C"].key_id, now_ms=base_ts + 2000
            )
            == 4
        )
        # Replaying the exact same .aegispack into C MUST raise BundleReplayError
        with pytest.raises(BundleReplayError):
            _ingest_bundle_into_node(
                queues["C"], a_via_b_to_c, trusted, expected_destination=keys["C"].key_id, now_ms=base_ts + 2500
            )

        # Route 2: E -> D -> C (delivers E's events to C via D)
        e_to_c = pack_relay_bundle(
            issuer_keypair=keys["E"],
            destination_node_id=keys["C"].key_id,
            envelopes=node_events["E"],
            max_hops=3,
            allowed_relays=[keys["D"].key_id],
            bundle_seq=1,
            now_ms=base_ts + 3000,
        )
        e_via_d_to_c = relay_forward_bundle(
            e_to_c,
            relay_keypair=keys["D"],
            trusted_nodes=trusted,
            next_hop_hint=keys["C"].key_id,
            now_ms=base_ts + 4000,
        )
        assert (
            _ingest_bundle_into_node(
                queues["C"], e_via_d_to_c, trusted, expected_destination=keys["C"].key_id, now_ms=base_ts + 5000
            )
            == 4
        )

        # Direct handoff from B and D into hub C
        for sender in ("B", "D"):
            b_to_c = pack_relay_bundle(
                issuer_keypair=keys[sender],
                destination_node_id=keys["C"].key_id,
                envelopes=node_events[sender],
                max_hops=2,
                bundle_seq=1,
                now_ms=base_ts + 6000,
            )
            assert (
                _ingest_bundle_into_node(
                    queues["C"], b_to_c, trusted, expected_destination=keys["C"].key_id, now_ms=base_ts + 7000
                )
                == 4
            )

        # Phase 3: Hub C now holds all 20 events and broadcasts consolidated .aegispack back to A, B, D, E
        all_c_envelopes = [
            ev for name in names for ev in node_events[name]
        ]
        for idx, target in enumerate(("A", "B", "D", "E"), start=1):
            relay_path = [keys["B"].key_id] if target == "A" else ([keys["D"].key_id] if target == "E" else [])
            hub_bundle = pack_relay_bundle(
                issuer_keypair=keys["C"],
                destination_node_id=keys[target].key_id,
                envelopes=all_c_envelopes,
                max_hops=3,
                allowed_relays=relay_path,
                bundle_seq=idx,
                now_ms=base_ts + 10_000,
            )
            if target == "A":
                hub_bundle = relay_forward_bundle(
                    hub_bundle,
                    relay_keypair=keys["B"],
                    trusted_nodes=trusted,
                    next_hop_hint=keys["A"].key_id,
                    now_ms=base_ts + 11_000,
                )
            elif target == "E":
                hub_bundle = relay_forward_bundle(
                    hub_bundle,
                    relay_keypair=keys["D"],
                    trusted_nodes=trusted,
                    next_hop_hint=keys["E"].key_id,
                    now_ms=base_ts + 11_000,
                )
            added = _ingest_bundle_into_node(
                queues[target],
                hub_bundle,
                trusted,
                expected_destination=keys[target].key_id,
                now_ms=base_ts + 12_000,
            )
            # Each target already had its own 4 local events, so exactly 16 new events are added
            assert added == 16

        # Phase 4: Verify all 5 nodes converged to the exact same 64-hex Merkle root over 20 events
        roots = {name: _compute_canonical_merkle_root(queues[name]) for name in names}
        assert len(set(roots.values())) == 1
        converged_root = roots["A"]
        assert len(converged_root) == 64
        for name in names:
            assert len(queues[name].get_all_audit_entries()) == 20
            queues[name].save_checkpoint(20, converged_root)
            cp = queues[name].get_latest_checkpoint()
            assert cp is not None and cp["merkle_root"] == converged_root
    finally:
        for q in queues.values():
            q.close()
