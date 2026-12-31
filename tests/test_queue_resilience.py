"""Wave 4 (T19-T23): Bundle Zip-Bomb Defense, AEGR Relay Security, Priority Sync, Circuit Breaker, DLQ Replay & WAL/Clock Resilience."""

from __future__ import annotations

import hashlib
import json
import zlib
from pathlib import Path

import pytest

from aegismesh.core.adaptive_sync import (
    SYNC_PROFILES,
    AdaptiveSyncController,
    SyncPriority,
    classify_envelope_priority,
    select_sync_profile,
)
from aegismesh.core.bundle import (
    BUNDLE_MAGIC,
    BUNDLE_VERSION,
    COMP_ZLIB,
    ED25519_SIG_LEN,
    HEADER_STRUCT,
    BundleBombError,
    BundleIntegrityError,
    decompress_bounded_zlib,
    pack_bundle,
    verify_and_unpack_bundle,
)
from aegismesh.core.crypto import (
    canonical_json,
    generate_keypair,
    sign_bytes,
    verify_sd_credential,
    issue_sd_credential,
)
from aegismesh.core.queue import StoreAndForwardQueue
from aegismesh.core.relay_bundle import (
    RelayHopLimitError,
    RelayIntegrityError,
    RelayLoopError,
    RelayPolicyError,
    pack_relay_bundle,
    relay_forward_bundle,
    verify_relay_bundle,
)


def test_t19_pre_decompression_signature_and_streaming_20x_zip_bomb_defense() -> None:
    issuer = generate_keypair()
    trusted = {issuer.key_id: issuer.public_key_raw}

    # 1. Forged signature over corrupt zlib payload MUST fail with BundleIntegrityError BEFORE zlib runs
    raw_valid = pack_bundle(
        issuer_keypair=issuer,
        envelopes=[{"msg": "hello"}],
        now_ms=1_798_700_000_000,
    )
    corrupted = bytearray(raw_valid)
    corrupted[-1] ^= 0xFF  # flip signature byte
    with pytest.raises(BundleIntegrityError):
        verify_and_unpack_bundle(bytes(corrupted), trusted, now_ms=1_798_700_001_000)

    # 2. Signed 25x+ compression bomb MUST be rejected by streaming 20x ratio cap
    bomb_raw = b"A" * (200 * 1024)  # 200 KiB of 'A' compresses to < 300 bytes (> 600x ratio!)
    bomb_wire = zlib.compress(bomb_raw, level=9)
    with pytest.raises(BundleBombError):
        decompress_bounded_zlib(bomb_wire, max_bytes=len(bomb_raw), max_ratio=20)

    # Also test signed .aegispack carrying a crafted high-expansion payload
    manifest_obj = {
        "bundle_id": "bomb-001",
        "issuer_node_id": issuer.key_id,
        "bundle_seq": 1,
        "created_at_ms": 1_798_700_000_000,
        "expires_at_ms": 1_798_799_000_000,
        "payload_sha256": hashlib.sha256(bomb_raw).hexdigest(),
        "uncompressed_bytes": len(bomb_raw),
        "max_expansion_ratio": 20,
        "counts": {},
    }
    m_bytes = canonical_json(manifest_obj)
    hdr = HEADER_STRUCT.pack(
        BUNDLE_MAGIC, BUNDLE_VERSION, 0, COMP_ZLIB, 0, len(m_bytes), len(bomb_wire), ED25519_SIG_LEN
    )
    digest = hashlib.sha256(hdr + m_bytes + bomb_wire).digest()
    sig = sign_bytes(issuer.private_key_raw, b"AEGIS-PACK-V1\x00" + digest)
    with pytest.raises(BundleBombError):
        verify_and_unpack_bundle(hdr + m_bytes + bomb_wire + sig, trusted, now_ms=1_798_700_001_000)


def test_t20_aegr_multihop_custody_loop_ttl_and_route_immutability() -> None:
    origin = generate_keypair()
    r1 = generate_keypair()
    r2 = generate_keypair()
    rogue = generate_keypair()
    dest = generate_keypair()
    trusted = {
        k.key_id: k.public_key_raw for k in (origin, r1, r2, rogue, dest)
    }

    raw0 = pack_relay_bundle(
        issuer_keypair=origin,
        destination_node_id=dest.key_id,
        envelopes=[{"id": "env-1"}],
        max_hops=2,
        allowed_relays=[r1.key_id, r2.key_id],
        now_ms=1_798_700_000_000,
    )
    raw1 = relay_forward_bundle(
        raw0, relay_keypair=r1, trusted_nodes=trusted, next_hop_hint=r2.key_id, now_ms=1_798_700_001_000
    )

    # Loop prevention: r1 cannot forward again
    with pytest.raises(RelayLoopError):
        relay_forward_bundle(
            raw1, relay_keypair=r1, trusted_nodes=trusted, next_hop_hint=dest.key_id, now_ms=1_798_700_002_000
        )

    # Unauthorized relay rejected
    with pytest.raises(RelayPolicyError):
        relay_forward_bundle(
            raw1, relay_keypair=rogue, trusted_nodes=trusted, next_hop_hint=dest.key_id, now_ms=1_798_700_002_000
        )

    raw2 = relay_forward_bundle(
        raw1, relay_keypair=r2, trusted_nodes=trusted, next_hop_hint=dest.key_id, now_ms=1_798_700_003_000
    )

    # Hop limit (TTL) exhausted after 2 hops
    with pytest.raises(RelayHopLimitError):
        relay_forward_bundle(
            raw2, relay_keypair=dest, trusted_nodes=trusted, next_hop_hint="end", now_ms=1_798_700_004_000
        )

    # Route-header immutability: mutating max_hops invalidates origin signature
    tampered_obj = json.loads(raw2[4:].decode("utf-8"))
    tampered_obj["route"]["max_hops"] = 8
    tampered_raw = b"AEGR" + canonical_json(tampered_obj)
    with pytest.raises(RelayIntegrityError):
        verify_relay_bundle(tampered_raw, trusted, expected_destination=dest.key_id, now_ms=1_798_700_005_000)

    # Valid 2-hop verification succeeds
    route, hops, manifest, payload = verify_relay_bundle(
        raw2, trusted, expected_destination=dest.key_id, now_ms=1_798_700_005_000
    )
    assert len(hops) == 2 and route.destination_node_id == dest.key_id
    assert payload["envelopes"] == [{"id": "env-1"}]


def test_t21_t22_priority_scheduler_circuit_breaker_and_safe_dlq_replay(tmp_path: Path) -> None:
    q = StoreAndForwardQueue(tmp_path / "resilience.db")
    try:
        assert select_sync_profile(bandwidth_kbps=5.0).name == "LORA"
        assert select_sync_profile(bandwidth_kbps=64.0).name == "2G"
        assert select_sync_profile(rtt_ms=650.0, bandwidth_kbps=2000.0).name == "SATELLITE"
        assert select_sync_profile(offline=True).name == "AIR_GAPPED"

        # Enqueue bulk payloads FIRST, then control-plane alerts & revocations
        q.enqueue_outbox("bulk-1", "peer-1", {"msg_type": "BULK_CREDENTIAL", "blob": "x" * 1200})
        q.enqueue_outbox("bulk-2", "peer-1", {"msg_type": "BULK_CREDENTIAL", "blob": "y" * 1200})
        q.enqueue_outbox("rev-1", "peer-1", {"msg_type": "REVOCATION_DELTA", "seq": 9})
        q.enqueue_outbox("alert-1", "peer-1", {"msg_type": "EQUIVOCATION_ALERT", "log_id": "bad"})

        ctrl = AdaptiveSyncController(q, SYNC_PROFILES["LORA"])
        batch = ctrl.next_dispatch_batch(respect_backoff=False, now=1000.0)
        ids = [m["msg_id"] for m in batch]
        # Control-plane alert & revocation MUST preempt bulk credentials under LORA 2 KiB cap
        assert ids[0] == "alert-1"
        assert ids[1] == "rev-1"
        assert classify_envelope_priority(batch[0]) == SyncPriority.EQUIVOCATION_ALERT

        # Circuit breaker: CLOSED -> OPEN -> HALF_OPEN -> CLOSED
        ctrl.set_profile(SYNC_PROFILES["LAN_FIBER"])  # cb_failure_threshold=3, cb_open_seconds=15.0
        for step in range(3):
            res = ctrl.record_send_result(
                msg_id="bulk-1", recipient="peer-2", success=False, error="timeout", now=2000.0 + step
            )
        assert res["circuit_state"] == "OPEN"
        assert q.allow_peer_request("peer-2", now=2005.0) is False
        # After open_seconds (15s), transitions to HALF_OPEN probe
        assert q.allow_peer_request("peer-2", now=2020.0) is True
        # Success closes circuit cleanly
        rec = ctrl.record_send_result(msg_id="alert-1", recipient="peer-2", success=True, now=2021.0)
        assert rec["circuit_state"] == "CLOSED"

        # Quarantine permanently blocks peer
        q.quarantine_peer("peer-2", now=2022.0)
        assert q.allow_peer_request("peer-2", now=99999.0) is False

        # Exhaust attempts on bulk-2 -> DEAD_LETTER -> idempotent operator DLQ replay
        for _ in range(10):
            st = q.record_delivery_failure("bulk-2", error="permanent_500", base_backoff_sec=0.0)
            if st == "DEAD_LETTER":
                break
        assert q.count_outbox("DEAD_LETTER") == 1
        requeued = ctrl.requeue_dlq_batch(max_items=10, extra_attempts=3)
        assert requeued == ["bulk-2"]
        assert q.count_outbox("DEAD_LETTER") == 0
        # Calling replay again is a safe no-op (idempotent)
        assert ctrl.requeue_dlq_batch(max_items=10, extra_attempts=3) == []
    finally:
        q.close()


def test_t23_clock_skew_boundary_and_bundle_ttl() -> None:
    from aegismesh.core.bundle import BundleExpiredError
    from aegismesh.core.crypto import ExpiredCredentialError

    issuer = generate_keypair()
    now = 1_798_700_000
    token = issue_sd_credential(
        issuer_keypair=issuer,
        subject_id="citizen:ye:clock",
        claims={"role": "auditor"},
        vct="AuditCredential",
        iat=now,
        ttl_seconds=3600,
    )
    # Exactly +60s future skew is accepted; +61s MUST raise ExpiredCredentialError
    ok_res = verify_sd_credential(token, issuer.public_key_raw, now=now - 60)
    assert ok_res["valid"] is True
    with pytest.raises(ExpiredCredentialError):
        verify_sd_credential(token, issuer.public_key_raw, now=now - 61)

    # Bundle exact TTL boundary (300s accepted, 301s rejected)
    raw_b = pack_bundle(issuer_keypair=issuer, envelopes=[{"ok": 1}], ttl_seconds=300, now_ms=now * 1000)
    trusted = {issuer.key_id: issuer.public_key_raw}
    verify_and_unpack_bundle(raw_b, trusted, now_ms=(now + 300) * 1000)
    with pytest.raises(BundleExpiredError):
        verify_and_unpack_bundle(raw_b, trusted, now_ms=(now + 301) * 1000)
