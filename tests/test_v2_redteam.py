"""v0.2.0 Red-Team Adversarial Security & Resilience Suite (RT-01 through RT-05)."""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

import pytest

from aegismesh.core.bundle import (
    BundleFormatError,
    BundleIntegrityError,
    BundleReplayError,
    pack_bundle,
    verify_and_unpack_bundle,
)
from aegismesh.core.codec import (
    DEFAULT_MAX_DEPTH,
    MAGIC,
    FLAG_RAW,
    TAG_BYTES,
    TAG_LIST,
    CodecError,
    DepthLimitError,
    QRChunkAssembler,
    QRFramingError,
    SizeLimitError,
    decode_canonical,
    encode_canonical,
    split_qr_chunks,
)
from aegismesh.core.crypto import RevocationList, generate_keypair
from aegismesh.core.merkle import MerkleTree
from aegismesh.core.queue import (
    RevocationEquivocationError,
    RevocationRollbackError,
    StoreAndForwardQueue,
)
from aegismesh.core.trust import (
    KeyRotationCert,
    KeyRotationError,
    RegistryRollbackError,
    TrustRegistrySnapshot,
    TrustRegistryStore,
)
from aegismesh.core.witness import (
    ConsistencyProofError,
    EquivocationError,
    QuorumError,
    SignedTreeHead,
    WitnessNode,
    verify_sth_quorum,
)


def _flip_byte(data: bytes, offset: int) -> bytes:
    buf = bytearray(data)
    buf[offset] ^= 0x01
    return bytes(buf)


# --- RT-01: Split-View / Equivocation & Threshold Witness Quorum (t-of-n) ---

def test_rt01_split_view_rejected_by_witness_quorum_and_consistency() -> None:
    origin = generate_keypair()
    witnesses = [WitnessNode(generate_keypair()) for _ in range(5)]
    witness_pubs = {w.witness_id: w.keypair.public_key_raw for w in witnesses}

    tree_a = MerkleTree([f"legit-{i}".encode() for i in range(6)])
    tree_b = MerkleTree([f"forked-{i}".encode() for i in range(6)])

    sth_a = SignedTreeHead.create(
        log_id="ministry-log",
        tree_size=6,
        merkle_root=tree_a.root_hex(),
        origin_keypair=origin,
    )
    # 3-of-5 honest witnesses co-sign sth_a
    for w in witnesses[:3]:
        wid, sig = w.cosign(sth_a, origin.public_key_raw)
        sth_a = sth_a.with_witness_sig(wid, sig)

    assert verify_sth_quorum(sth_a, origin.public_key_raw, witness_pubs, threshold=3) == 3

    # Malicious origin crafts diverging sth_b at identical tree_size=6
    sth_b = SignedTreeHead.create(
        log_id="ministry-log",
        tree_size=6,
        merkle_root=tree_b.root_hex(),
        origin_keypair=origin,
    )
    # Honest witness MUST refuse to co-sign conflicting root at tree_size=6
    with pytest.raises(EquivocationError):
        witnesses[0].cosign(sth_b, origin.public_key_raw)

    # Even if 2 un-notified witnesses sign sth_b, threshold t=3 MUST reject it
    for w in witnesses[3:]:
        wid, sig = w.cosign(sth_b, origin.public_key_raw)
        sth_b = sth_b.with_witness_sig(wid, sig)
    with pytest.raises(QuorumError):
        verify_sth_quorum(sth_b, origin.public_key_raw, witness_pubs, threshold=3)

    # Even if a forked tree grows to size 8, consistency proof against sth_a MUST fail
    tree_b_8 = MerkleTree([f"forked-{i}".encode() for i in range(8)])
    sth_b_8 = SignedTreeHead.create(
        log_id="ministry-log",
        tree_size=8,
        merkle_root=tree_b_8.root_hex(),
        origin_keypair=origin,
    )
    # Fresh witnesses sign sth_b_8
    fresh_witnesses = [WitnessNode(generate_keypair()) for _ in range(3)]
    fresh_pubs = {w.witness_id: w.keypair.public_key_raw for w in fresh_witnesses}
    for w in fresh_witnesses:
        wid, sig = w.cosign(sth_b_8, origin.public_key_raw)
        sth_b_8 = sth_b_8.with_witness_sig(wid, sig)

    with pytest.raises(ConsistencyProofError):
        verify_sth_quorum(
            sth_b_8,
            origin.public_key_raw,
            fresh_pubs,
            threshold=3,
            previous_sth=sth_a,
            consistency_proof=tree_b_8.consistency_proof(6, 8),
        )


# --- RT-02: Revocation List Rollback & Same-Seq Equivocation Across SQLite Restart ---

def test_rt02_revocation_rollback_blocked_across_sqlite_restart(tmp_path: Path) -> None:
    issuer = generate_keypair()
    db_path = tmp_path / "rev_guard.db"

    rl_v1 = RevocationList(issuer.key_id, size=1024, seq=1, revoked_indices=set()).export_signed(
        issuer.private_key_raw
    )
    rl_v2 = RevocationList(issuer.key_id, size=1024, seq=2, revoked_indices={42}).export_signed(
        issuer.private_key_raw
    )
    rl_v2_equiv = RevocationList(issuer.key_id, size=1024, seq=2, revoked_indices=set()).export_signed(
        issuer.private_key_raw
    )

    q1 = StoreAndForwardQueue(db_path)
    q1.apply_revocation_list(rl_v1, issuer.public_key_raw)
    loaded = q1.apply_revocation_list(rl_v2, issuer.public_key_raw)
    assert loaded.is_revoked(42) is True
    assert q1.get_revocation_seq(issuer.key_id) == 2

    # Same-seq conflicting digest MUST fail
    with pytest.raises(RevocationEquivocationError):
        q1.apply_revocation_list(rl_v2_equiv, issuer.public_key_raw)
    q1.close()

    # Reopen SQLite from disk — replaying seq=1 MUST still be rejected!
    q2 = StoreAndForwardQueue(db_path)
    try:
        with pytest.raises(RevocationRollbackError):
            q2.apply_revocation_list(rl_v1, issuer.public_key_raw)
        assert q2.get_revocation_seq(issuer.key_id) == 2
    finally:
        q2.close()


# --- RT-03: Hostile Key Rotation & Trust Registry Rollback ---

def test_rt03_hostile_key_rotation_and_registry_rollback_rejected() -> None:
    authority = generate_keypair()
    old_kp = generate_keypair()
    new_kp = generate_keypair()
    attacker = generate_keypair()

    store = TrustRegistryStore(authority.public_key_raw)
    snap1 = TrustRegistrySnapshot.create(
        version=1,
        authority_keypair=authority,
        peers={"university": old_kp.public_key_raw},
    )
    store.apply_snapshot(snap1)

    valid_cert = KeyRotationCert.create(
        peer_id="university",
        seq=1,
        old_keypair=old_kp,
        new_keypair=new_kp,
    )

    # 1. Forged old_sig (attacker tries to hijack university)
    forged_old = KeyRotationCert(
        **{**valid_cert.to_dict(), "old_sig": b"\x00" * 64}
    )
    with pytest.raises(KeyRotationError):
        store.apply_rotation(forged_old)

    # 2. Missing/forged new_sig PoP
    forged_new = KeyRotationCert(
        **{**valid_cert.to_dict(), "new_sig": b"\x00" * 64}
    )
    with pytest.raises(KeyRotationError):
        store.apply_rotation(forged_new)

    # 3. Domain-separated signature swap
    swapped = KeyRotationCert(
        **{**valid_cert.to_dict(), "old_sig": valid_cert.new_sig, "new_sig": valid_cert.old_sig}
    )
    with pytest.raises(KeyRotationError):
        store.apply_rotation(swapped)

    # 4. Valid dual-signed rotation succeeds; replaying it MUST fail
    store.apply_rotation(valid_cert)
    assert store.peers["university"] == new_kp.public_key_raw
    with pytest.raises(KeyRotationError):
        store.apply_rotation(valid_cert)

    # 5. Registry snapshot rollback MUST fail
    snap2 = TrustRegistrySnapshot.create(
        version=2,
        authority_keypair=authority,
        peers={"university": new_kp.public_key_raw},
    )
    store.apply_snapshot(snap2)
    with pytest.raises(RegistryRollbackError):
        store.apply_snapshot(snap1)


# --- RT-04: Air-Gapped .aegispack Tamper & Replay Across Restart ---

def test_rt04_airgap_bundle_tamper_and_replay_blocked(tmp_path: Path) -> None:
    issuer = generate_keypair()
    trusted = {issuer.key_id: issuer.public_key_raw}
    raw = pack_bundle(
        issuer_keypair=issuer,
        envelopes=[{"msg_id": "m-1", "data": "offline-degree-sync"}],
        bundle_seq=1,
    )

    # 1. Flip 1 byte in header, manifest, payload, and signature -> all MUST fail
    for offset in (0, 25, len(raw) - 80, len(raw) - 5):
        with pytest.raises((BundleFormatError, BundleIntegrityError)):
            verify_and_unpack_bundle(_flip_byte(raw, offset), trusted)

    # 2. Valid unpack + durable SQLite replay protection across restart
    manifest, payload = verify_and_unpack_bundle(raw, trusted)
    assert payload["envelopes"][0]["msg_id"] == "m-1"

    db_path = tmp_path / "bundle.db"
    q1 = StoreAndForwardQueue(db_path)
    q1.record_bundle_import(manifest.bundle_id, manifest.issuer_node_id, hashlib.sha256(raw).hexdigest())
    q1.close()

    q2 = StoreAndForwardQueue(db_path)
    try:
        with pytest.raises(BundleReplayError):
            q2.record_bundle_import(manifest.bundle_id, manifest.issuer_node_id, hashlib.sha256(raw).hexdigest())
    finally:
        q2.close()


# --- RT-05: Binary Codec & QR Framing Fuzz / DoS Resistance + Circuit Breaker / DLQ ---

def test_rt05_codec_dos_and_qr_reassembly_and_dlq_circuit_breaker(tmp_path: Path) -> None:
    sample = {"node": "university", "seq": 42, "ok": True, "score": 3.92, "blob": b"\x01\x02\x03", "items": [1, -5, None]}
    encoded = encode_canonical(sample, compress=True)
    assert decode_canonical(encoded) == sample

    # 1. Every strict prefix truncation raises CodecError
    for k in range(len(encoded)):
        with pytest.raises(CodecError):
            decode_canonical(encoded[:k])

    # 2. Trailing garbage raises CodecError
    with pytest.raises(CodecError):
        decode_canonical(encoded + b"\x00")

    # 3. Recursion bomb exceeds DEFAULT_MAX_DEPTH -> DepthLimitError (never RecursionError)
    bomb_body = bytes([TAG_LIST]) + struct.pack(">I", 1)
    recursion_bomb = MAGIC + bytes([FLAG_RAW]) + (bomb_body * (DEFAULT_MAX_DEPTH + 5)) + b"\x00"
    with pytest.raises(DepthLimitError):
        decode_canonical(recursion_bomb)

    # 4. Oversized length prefix (0xFFFFFFFF) -> SizeLimitError in O(1) without MemoryError
    oversized = MAGIC + bytes([FLAG_RAW, TAG_BYTES]) + struct.pack(">I", 0xFFFFFFFF) + b"abcd"
    with pytest.raises(SizeLimitError):
        decode_canonical(oversized)

    # 5. Air-gapped QR chunking out-of-order reassembly & conflict detection
    chunks = split_qr_chunks(encoded, max_chunk_bytes=20)
    assert len(chunks) >= 2
    asm = QRChunkAssembler()
    for ch in reversed(chunks):
        res = asm.add(ch)
    assert res == encoded

    # 6. DLQ & Per-Peer Circuit Breaker in SQLite WAL
    q = StoreAndForwardQueue(tmp_path / "dlq.db")
    try:
        q.enqueue_outbox("msg-dlq", "peer-1", {"a": 1}, max_attempts=2)
        assert q.record_delivery_failure("msg-dlq", "timeout") == "PENDING"
        assert q.record_delivery_failure("msg-dlq", "timeout") == "DEAD_LETTER"
        assert len(q.list_dead_letters()) == 1
        assert q.requeue_dead_letter("msg-dlq", extra_attempts=2) is True
        assert q.count_outbox("PENDING") == 1

        # Circuit breaker trips after 3 failures and blocks requests
        assert q.allow_peer_request("peer-1", now=100.0) is True
        q.record_peer_failure("peer-1", failure_threshold=3, open_seconds=30.0, now=100.0)
        q.record_peer_failure("peer-1", failure_threshold=3, open_seconds=30.0, now=101.0)
        assert q.record_peer_failure("peer-1", failure_threshold=3, open_seconds=30.0, now=102.0) == "OPEN"
        assert q.allow_peer_request("peer-1", now=110.0) is False
        assert q.allow_peer_request("peer-1", now=135.0) is True  # HALF_OPEN probe allowed

        # Quarantine on equivocation permanently blocks until operator clears
        q.quarantine_peer("peer-bad", now=200.0)
        assert q.allow_peer_request("peer-bad", now=999999.0) is False
    finally:
        q.close()
