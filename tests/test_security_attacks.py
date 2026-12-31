"""Adversarial security test suite mapped 1-to-1 to docs/THREAT_MODEL.md (STRIDE)."""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest

from aegismesh.core.crypto import InvalidSignatureError, generate_keypair
from aegismesh.core.envelope import (
    RecipientMismatchError,
    TimestampSkewError,
    create_signed_envelope,
)
from aegismesh.core.node import (
    AegisNode,
    LogTamperingError,
    ReplayAttackError,
    UntrustedPeerError,
)


def test_replay_attack_blocked_and_persisted_across_restart(tmp_path: Path) -> None:
    univ_kp = generate_keypair()
    min_kp = generate_keypair()
    min_db = tmp_path / "ministry.db"

    ministry = AegisNode("ministry", min_kp, min_db)
    ministry.register_peer(univ_kp.public_key_raw)

    env = create_signed_envelope(
        sender_keypair=univ_kp,
        recipient_id=min_kp.key_id,
        payload={"action": "register_degree", "student_id": "S-100"},
    )

    # First delivery succeeds
    res = ministry.receive_envelope(env)
    assert res["accepted"] is True

    # Immediate replay attack is blocked
    with pytest.raises(ReplayAttackError):
        ministry.receive_envelope(env)

    ministry.close()

    # Restart node from SQLite WAL DB — replay attack MUST still be blocked!
    ministry_restarted = AegisNode("ministry", min_kp, min_db)
    ministry_restarted.register_peer(univ_kp.public_key_raw)
    try:
        with pytest.raises(ReplayAttackError):
            ministry_restarted.receive_envelope(env)
    finally:
        ministry_restarted.close()


def test_expired_envelope_rejected(tmp_path: Path) -> None:
    sender = generate_keypair()
    receiver = generate_keypair()
    node = AegisNode("receiver", receiver, tmp_path / "r.db", max_skew_seconds=300)
    node.register_peer(sender.public_key_raw)
    try:
        stale_env = create_signed_envelope(
            sender_keypair=sender,
            recipient_id=receiver.key_id,
            payload={"msg": "old"},
            timestamp=int(time.time()) - 600,
        )
        with pytest.raises(TimestampSkewError):
            node.receive_envelope(stale_env)
    finally:
        node.close()


def test_mitm_recipient_swap_payload_swap_and_untrusted_sender_rejected(tmp_path: Path) -> None:
    univ = generate_keypair()
    ministry = generate_keypair()
    verifier = generate_keypair()
    rogue = generate_keypair()

    min_node = AegisNode("ministry", ministry, tmp_path / "m.db")
    min_node.register_peer(univ.public_key_raw)
    try:
        # 1. Untrusted sender (MITM key substitution)
        rogue_env = create_signed_envelope(rogue, ministry.key_id, {"fake": True})
        with pytest.raises(UntrustedPeerError):
            min_node.receive_envelope(rogue_env)

        # 2. Recipient redirection MITM (signed for verifier, replayed to ministry)
        for_verifier = create_signed_envelope(univ, verifier.key_id, {"secret": 1})
        with pytest.raises(RecipientMismatchError):
            min_node.receive_envelope(for_verifier)

        # 3. Payload tampering in transit
        valid_env = create_signed_envelope(univ, ministry.key_id, {"amount": 100})
        tampered = dict(valid_env)
        tampered["payload_b64"] = "A" + tampered["payload_b64"][1:]
        with pytest.raises(InvalidSignatureError):
            min_node.receive_envelope(tampered)
    finally:
        min_node.close()


def test_merkle_log_tampering_detected_immediately(tmp_path: Path) -> None:
    univ_kp = generate_keypair()
    min_kp = generate_keypair()
    db_path = tmp_path / "audit.db"

    univ = AegisNode("university", univ_kp, db_path)
    univ.send_message(min_kp.key_id, {"doc": "degree-1"})
    univ.send_message(min_kp.key_id, {"doc": "degree-2"})

    clean_audit = univ.audit_state(raise_on_tamper=True)
    assert clean_audit["integrity_ok"] is True
    assert clean_audit["tree_size"] == 2
    univ.close()

    # Attacker modifies 1 byte directly in SQLite audit_log
    conn = sqlite3.connect(str(db_path))
    row = conn.execute("SELECT seq, entry_json FROM audit_log WHERE seq = 1").fetchone()
    tampered_json = row[1].replace("timestamp", "timeStamp")
    conn.execute("UPDATE audit_log SET entry_json = ? WHERE seq = 1", (tampered_json,))
    conn.commit()
    conn.close()

    # Re-open node and audit — MUST detect tampering immediately!
    univ_check = AegisNode("university", univ_kp, db_path)
    try:
        state = univ_check.audit_state(raise_on_tamper=False)
        assert state["integrity_ok"] is False
        assert 1 in state["tampered_seqs"]
        assert state["checkpoint_ok"] is False
        with pytest.raises(LogTamperingError):
            univ_check.audit_state(raise_on_tamper=True)
    finally:
        univ_check.close()
