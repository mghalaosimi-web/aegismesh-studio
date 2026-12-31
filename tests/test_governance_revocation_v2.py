"""Security & Red-Team Tests for k-of-n Witness Quorum Rotation, Equivocation Alerts & Revocation Compaction."""

from __future__ import annotations

import pytest

from aegismesh.core.crypto import InvalidSignatureError, RevocationList, generate_keypair
from aegismesh.core.governance import (
    EquivocationAlert,
    EquivocationProofError,
    QuorumRotationError,
    WitnessQuorumEpoch,
    WitnessQuorumGovernor,
)
from aegismesh.core.revocation_compaction import (
    RetiredIndexError,
    RevocationChainVerifier,
    RevocationCheckpoint,
    RevocationRollbackError,
)
from aegismesh.core.witness import SignedTreeHead


def test_witness_quorum_dual_threshold_rotation_and_attack_rejections() -> None:
    w1, w2, w3, w4, w5 = [generate_keypair() for _ in range(5)]

    # Genesis: 2-of-3 {w1, w2, w3}
    e1 = WitnessQuorumEpoch.create_genesis(
        witness_keypairs=[w1, w2, w3],
        threshold=2,
        issued_ts=1_700_000_000,
    )
    gov = WitnessQuorumGovernor(e1)
    assert gov.current.epoch == 1
    assert gov.current.threshold == 2

    # Valid rotation to 3-of-4 {w2, w3, w4, w5}: signed by 2 outgoing (w1, w2) and 3 incoming (w2, w4, w5)
    new_set = {kp.key_id: kp.public_key_raw for kp in (w2, w3, w4, w5)}
    e2 = WitnessQuorumEpoch.propose_rotation(
        previous=e1,
        new_witnesses=new_set,
        new_threshold=3,
        outgoing_signers=[w1, w2],
        incoming_signers=[w2, w4, w5],
        issued_ts=1_700_000_100,
    )
    gov.apply_rotation(e2)
    assert gov.current.epoch == 2
    assert gov.current.threshold == 3

    # Attack 1: Insufficient outgoing quorum (only 2 of 3 when current threshold is 3)
    bad_out = WitnessQuorumEpoch.propose_rotation(
        previous=e2,
        new_witnesses={w1.key_id: w1.public_key_raw, w2.key_id: w2.public_key_raw},
        new_threshold=2,
        outgoing_signers=[w2, w3],
        incoming_signers=[w1, w2],
        issued_ts=1_700_000_200,
    )
    with pytest.raises(QuorumRotationError, match="outgoing"):
        gov.apply_rotation(bad_out)

    # Attack 2: Insufficient incoming proof-of-possession (only 1 of 2 when new_threshold is 2)
    bad_in = WitnessQuorumEpoch.propose_rotation(
        previous=e2,
        new_witnesses={w1.key_id: w1.public_key_raw, w2.key_id: w2.public_key_raw},
        new_threshold=2,
        outgoing_signers=[w2, w3, w4],
        incoming_signers=[w1],
        issued_ts=1_700_000_200,
    )
    with pytest.raises(QuorumRotationError, match="incoming"):
        gov.apply_rotation(bad_in)

    # Attack 3: Epoch replay / rollback
    with pytest.raises(QuorumRotationError, match="Non-sequential"):
        gov.apply_rotation(e2)


def test_verifiable_merkle_equivocation_alert_and_forgery_rejection() -> None:
    origin = generate_keypair()
    reporter = generate_keypair()
    w1, w2 = generate_keypair(), generate_keypair()
    gov = WitnessQuorumGovernor(
        WitnessQuorumEpoch.create_genesis(witness_keypairs=[w1, w2], threshold=2, issued_ts=100)
    )

    # Malicious origin signs TWO conflicting roots at the exact same tree_size=12
    sth_a = SignedTreeHead.create(
        log_id="ministry-edu-log",
        tree_size=12,
        merkle_root="a" * 64,
        origin_keypair=origin,
        timestamp=1_700_001_000,
    )
    sth_b = SignedTreeHead.create(
        log_id="ministry-edu-log",
        tree_size=12,
        merkle_root="b" * 64,
        origin_keypair=origin,
        timestamp=1_700_001_005,
    )

    alert = EquivocationAlert.create(
        origin_pubkey=origin.public_key_raw,
        sth_a=sth_a,
        sth_b=sth_b,
        reporter_keypair=reporter,
        detected_ts=1_700_001_010,
    )
    alert.verify(origin.public_key_raw, reporter_pubkey=reporter.public_key_raw)

    # Submitting valid fraud proof quarantines the offending log
    alert_id = gov.submit_equivocation_alert(alert, expected_origin_pubkey=origin.public_key_raw)
    assert len(alert_id) == 64
    assert gov.is_log_quarantined("ministry-edu-log")

    # Forged alert 1: identical roots must be rejected
    with pytest.raises(EquivocationProofError, match="identical"):
        EquivocationAlert.create(
            origin_pubkey=origin.public_key_raw,
            sth_a=sth_a,
            sth_b=sth_a,
        )

    # Forged alert 2: STH signed by an attacker key instead of origin must be rejected
    attacker = generate_keypair()
    forged_sth = SignedTreeHead.create(
        log_id="ministry-edu-log",
        tree_size=12,
        merkle_root="c" * 64,
        origin_keypair=attacker,
        timestamp=1_700_001_005,
    )
    with pytest.raises(EquivocationProofError, match="Invalid origin"):
        EquivocationAlert.create(
            origin_pubkey=origin.public_key_raw,
            sth_a=sth_a,
            sth_b=forged_sth,
        )


def test_revocation_checkpoint_compaction_and_sequential_anti_rollback() -> None:
    issuer = generate_keypair()
    verifier = RevocationChainVerifier()

    # Checkpoint 1: sparse revocations at indices 12 and 400
    rl1 = RevocationList(issuer_id=issuer.key_id, size=16384, seq=1, revoked_indices={12, 400})
    cp1 = RevocationCheckpoint.compact_from_list(rl1, issuer, iat=1_700_000_000)
    assert cp1.encoding in ("rle_sparse_z", "bitstring_z")
    verifier.apply_checkpoint(cp1, issuer.public_key_raw)
    assert verifier.is_revoked_strict(issuer.key_id, 12) is True
    assert verifier.is_revoked_strict(issuer.key_id, 400) is True
    assert verifier.is_revoked_strict(issuer.key_id, 401) is False

    # Checkpoint 2: advance base_offset to 128 (retiring old epoch < 128) and add revocation 900
    rl2 = RevocationList(issuer_id=issuer.key_id, size=16384, seq=2, revoked_indices={12, 400, 900})
    cp2 = RevocationCheckpoint.compact_from_list(
        rl2,
        issuer,
        prev_checkpoint_hash=cp1.checkpoint_hash(),
        retired_before_index=128,
        iat=1_700_000_500,
    )
    assert cp2.base_offset == 128
    verifier.apply_checkpoint(cp2, issuer.public_key_raw)
    assert verifier.check_status(issuer.key_id, 12) == "RETIRED_COMPACTED"
    with pytest.raises(RetiredIndexError):
        verifier.is_revoked_strict(issuer.key_id, 12)
    assert verifier.is_revoked_strict(issuer.key_id, 400) is True
    assert verifier.is_revoked_strict(issuer.key_id, 900) is True

    # Attack 1: Replay / rollback to seq=1
    with pytest.raises(RevocationRollbackError, match="rollback"):
        verifier.apply_checkpoint(cp1, issuer.public_key_raw)

    # Attack 2: Broken hash chain (wrong prev_checkpoint_hash)
    rl3_broken = RevocationList(issuer_id=issuer.key_id, size=16384, seq=3, revoked_indices={400, 900, 905})
    cp3_broken = RevocationCheckpoint.compact_from_list(
        rl3_broken,
        issuer,
        prev_checkpoint_hash="f" * 64,
        retired_before_index=128,
        iat=1_700_000_600,
    )
    with pytest.raises(RevocationRollbackError, match="hash-chain"):
        verifier.apply_checkpoint(cp3_broken, issuer.public_key_raw)

    # Attack 3: Silent un-revocation (drops index 400 while keeping valid hash chain)
    rl3_unrevoke = RevocationList(issuer_id=issuer.key_id, size=16384, seq=3, revoked_indices={900})
    cp3_unrevoke = RevocationCheckpoint.compact_from_list(
        rl3_unrevoke,
        issuer,
        prev_checkpoint_hash=cp2.checkpoint_hash(),
        retired_before_index=128,
        iat=1_700_000_600,
    )
    with pytest.raises(RevocationRollbackError, match="un-revocation"):
        verifier.apply_checkpoint(cp3_unrevoke, issuer.public_key_raw)

    # Attack 4: Wrong issuer public key must fail signature check
    other = generate_keypair()
    with pytest.raises(InvalidSignatureError):
        verifier.apply_checkpoint(cp2, other.public_key_raw)
