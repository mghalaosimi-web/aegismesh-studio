"""Fault-Injection Tests: SQLite WAL Abrupt Power-Loss Recovery, ±300s Clock Skew & Golden Vectors."""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

import pytest

from aegismesh.core.crypto import (
    ExpiredCredentialError,
    InvalidSignatureError,
    RevocationList,
    RevokedCredentialError,
    b64url_decode,
    generate_keypair,
    issue_sd_credential,
    verify_sd_credential,
)
from aegismesh.core.envelope import (
    TimestampSkewError,
    create_signed_envelope,
    verify_signed_envelope,
)
from aegismesh.core.merkle import MerkleTree
from aegismesh.core.queue import RevocationRollbackError, StoreAndForwardQueue


def test_sqlite_wal_abrupt_power_loss_and_torn_wal_tail_recovery(tmp_path: Path) -> None:
    """Simulate sudden power cut before WAL checkpoint + torn trailing WAL frame."""
    live_dir = tmp_path / "live"
    crash_dir = tmp_path / "crash_recovery"
    live_dir.mkdir()
    crash_dir.mkdir()

    db_live = live_dir / "node.db"
    q = StoreAndForwardQueue(db_live)
    assert q.journal_mode() == "wal"

    # Disable autocheckpoint so committed transactions live strictly in node.db-wal
    with q._lock:
        q._conn.execute("PRAGMA wal_autocheckpoint = 0;")

    issuer = generate_keypair()
    rl = RevocationList(issuer_id=issuer.key_id, size=1024, seq=7, revoked_indices={19, 42})
    signed_rl = rl.export_signed(issuer.private_key_raw, iat=1_700_000_000)

    expected_leaves: list[bytes] = []
    for i in range(1, 6):
        env = create_signed_envelope(
            issuer,
            recipient_id="ministry",
            payload={"seq": i, "doc": f"diploma-{i}"},
            msg_id=f"power-msg-{i}",
            timestamp=1_700_000_000 + i,
            nonce=f"nonce-power-{i}",
        )
        assert q.enqueue_outbox(env["msg_id"], "ministry", env) is True
        q.record_inbound(env, {"seq": i, "doc": f"diploma-{i}"})
        entry_bytes = json.dumps({"seq": i, "msg_id": env["msg_id"]}, sort_keys=True).encode("utf-8")
        expected_leaves.append(entry_bytes)
        q.append_audit_entry(f"evt-{i}", entry_bytes)

    q.apply_revocation_list(signed_rl, issuer.public_key_raw)

    tree_before = MerkleTree()
    for leaf in expected_leaves:
        tree_before.append(leaf)
    expected_root = tree_before.root_hex()
    q.save_checkpoint(tree_before.size, expected_root)

    # Simulate abrupt power loss: copy raw .db and -wal WITHOUT closing or checkpointing, and WITHOUT -shm
    wal_live = Path(str(db_live) + "-wal")
    assert wal_live.exists() and wal_live.stat().st_size > 0
    db_crash = crash_dir / "node.db"
    wal_crash = Path(str(db_crash) + "-wal")
    shutil.copy2(db_live, db_crash)
    shutil.copy2(wal_live, wal_crash)
    q.close()

    # Inject a torn/corrupted trailing WAL frame (mid-write power failure)
    with wal_crash.open("ab") as fh:
        fh.write(b"\xde\xad\xbe\xef" * 17)

    # Reopen after simulated power restoration
    q_recovered = StoreAndForwardQueue(db_crash)
    try:
        assert q_recovered.count_outbox("PENDING") == 5
        assert len(q_recovered.list_inbox()) == 5
        assert q_recovered.get_revocation_seq(issuer.key_id) == 7

        # Replay of recovered nonce MUST still be rejected
        assert q_recovered.is_nonce_seen("nonce-power-3") is True
        with pytest.raises(sqlite3.IntegrityError):
            q_recovered.record_inbound(
                {
                    "msg_id": "dup-after-crash",
                    "sender": issuer.key_id,
                    "nonce": "nonce-power-3",
                    "timestamp": 1_700_000_003,
                },
                {"seq": 3},
            )

        # Anti-rollback revocation state survived crash
        stale_rl = RevocationList(issuer_id=issuer.key_id, size=1024, seq=6, revoked_indices={19})
        with pytest.raises(RevocationRollbackError):
            q_recovered.apply_revocation_list(
                stale_rl.export_signed(issuer.private_key_raw, iat=1_699_999_999),
                issuer.public_key_raw,
            )

        # Recomputed Merkle root from recovered audit_log matches pre-crash root 100%
        entries = q_recovered.get_all_audit_entries()
        assert len(entries) == 5
        tree_after = MerkleTree()
        for row in entries:
            tree_after.append(row["entry_json"].encode("utf-8"))
        assert tree_after.root_hex() == expected_root
        cp = q_recovered.get_latest_checkpoint()
        assert cp is not None and cp["merkle_root"] == expected_root
    finally:
        q_recovered.close()


def test_boundary_clock_skew_300s_envelopes_and_sd_jwt_boundaries() -> None:
    """Verify exact ±300s envelope skew boundaries and SD-JWT iat/exp boundaries."""
    sender = generate_keypair()
    base_now = 1_798_670_500

    # Exact valid boundaries: -300s, 0s, +300s MUST PASS
    for offset in (-300, 0, 300):
        env = create_signed_envelope(
            sender,
            recipient_id="verifier",
            payload={"offset": offset},
            timestamp=base_now + offset,
        )
        decoded = verify_signed_envelope(
            env,
            sender.public_key_raw,
            expected_recipient_id="verifier",
            max_skew_seconds=300,
            now=base_now,
        )
        assert decoded["offset"] == offset

    # Exact invalid boundaries: -301s and +301s MUST FAIL with TimestampSkewError
    for offset in (-301, 301):
        env = create_signed_envelope(
            sender,
            recipient_id="verifier",
            payload={"offset": offset},
            timestamp=base_now + offset,
        )
        with pytest.raises(TimestampSkewError):
            verify_signed_envelope(
                env,
                sender.public_key_raw,
                expected_recipient_id="verifier",
                max_skew_seconds=300,
                now=base_now,
            )

    # SD-JWT exact iat (-60s allowed future skew) and exp boundaries
    iat = base_now
    ttl = 3600
    cred = issue_sd_credential(
        sender,
        subject_id="citizen:ye:1",
        claims={"role": "inspector"},
        ttl_seconds=ttl,
        iat=iat,
    )
    # Exactly at iat - 60 and exp -> PASS
    assert verify_sd_credential(cred, sender.public_key_raw, now=iat - 60)["valid"] is True
    assert verify_sd_credential(cred, sender.public_key_raw, now=iat + ttl)["valid"] is True
    # 1 second past either boundary -> REJECT
    with pytest.raises(ExpiredCredentialError):
        verify_sd_credential(cred, sender.public_key_raw, now=iat - 61)
    with pytest.raises(ExpiredCredentialError):
        verify_sd_credential(cred, sender.public_key_raw, now=iat + ttl + 1)


def test_shared_golden_vectors_python_parity() -> None:
    """Verify all shared Golden Vectors in Python so JS parity runner checks the exact same artifacts."""
    vec_path = Path(__file__).parent / "golden_vectors.json"
    vectors = json.loads(vec_path.read_text(encoding="utf-8"))
    pub_raw = b64url_decode(vectors["issuer_public_key"]["public_key_b64"])
    ref_now = int(vectors["reference_now"])
    rev_list = vectors["revocation_list"]

    # 1. Valid full credential (5/5 claims, rev_idx=5 not revoked)
    res_full = verify_sd_credential(
        vectors["sd_jwt_valid_full"]["token"],
        pub_raw,
        revocation_list=rev_list,
        now=ref_now,
    )
    assert res_full["valid"] is True
    assert len(res_full["disclosed_claims"]) == 5

    # 2. Selective disclosure (2/5 claims)
    res_sd = verify_sd_credential(
        vectors["sd_jwt_selective_2_of_5"]["token"],
        pub_raw,
        revocation_list=rev_list,
        now=ref_now,
    )
    assert sorted(res_sd["disclosed_claims"].keys()) == ["degree", "university"]
    assert res_sd["hidden_claims"] == 3

    # 3. 1-byte tampered token MUST fail Ed25519 signature verification
    with pytest.raises(InvalidSignatureError):
        verify_sd_credential(vectors["sd_jwt_tampered_1b"]["token"], pub_raw, now=ref_now)

    # 4. Revoked credential (rev_idx=42) MUST fail revocation check
    with pytest.raises(RevokedCredentialError):
        verify_sd_credential(
            vectors["sd_jwt_revoked"]["token"],
            pub_raw,
            revocation_list=rev_list,
            now=ref_now,
        )

    # 5. Deterministic RFC 6962 Merkle tree over golden leaves
    tree = MerkleTree()
    for leaf_str in vectors["merkle_rfc6962_leaves"]:
        tree.append(leaf_str.encode("utf-8"))
    root_hex = tree.root_hex()
    assert len(root_hex) == 64
    for idx, leaf_str in enumerate(vectors["merkle_rfc6962_leaves"]):
        proof = tree.inclusion_proof(idx)
        assert MerkleTree.verify_inclusion(leaf_str.encode("utf-8"), idx, tree.size, proof, root_hex)
