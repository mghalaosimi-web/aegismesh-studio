"""Live 3-node institutional simulation: University, Ministry, Verifier across network blackout."""

from __future__ import annotations

import threading
from pathlib import Path

from aegismesh.core.crypto import (
    RevocationList,
    generate_keypair,
    issue_sd_credential,
    present_sd_credential,
    verify_sd_credential,
)
from aegismesh.core.merkle import MerkleTree, verify_consistency_proof, verify_inclusion_proof
from aegismesh.core.node import AegisNode, http_transport
from aegismesh.core.crypto import canonical_json


def _start_node_server(node: AegisNode) -> tuple[object, str, threading.Thread]:
    server = node.create_http_server(host="127.0.0.1", port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{port}", thread


def test_three_node_offline_partition_recovery_and_merkle_convergence(tmp_path: Path) -> None:
    # 1. Provision 3 sovereign institutional nodes
    univ_kp = generate_keypair()
    min_kp = generate_keypair()
    ver_kp = generate_keypair()

    university = AegisNode("university", univ_kp, tmp_path / "university.db")
    ministry = AegisNode("ministry", min_kp, tmp_path / "ministry.db")
    verifier = AegisNode("verifier", ver_kp, tmp_path / "verifier.db")

    try:
        # Verify SQLite WAL mode is active on all 3 nodes
        assert university.queue.journal_mode() == "wal"
        assert ministry.queue.journal_mode() == "wal"
        assert verifier.queue.journal_mode() == "wal"

        # Pin mutual trust keys (out-of-band institutional PKI)
        for node in (university, ministry, verifier):
            node.register_peer(univ_kp.public_key_raw)
            node.register_peer(min_kp.public_key_raw)
            node.register_peer(ver_kp.public_key_raw)

        # 2. Issue SD-JWT credential & verify 100% offline with selective disclosure + revocation list
        full_degree = issue_sd_credential(
            issuer_keypair=univ_kp,
            subject_id="citizen:ye:20260001",
            claims={
                "student_name": "Amira Saleh",
                "national_id": "YE-88442211",
                "degree": "BSc Information Security",
                "graduation_year": 2026,
                "gpa": 3.92,
            },
            vct="UniversityDegreeCredential",
            revocation_index=5,
        )
        disclosed_degree = present_sd_credential(full_degree, ["degree", "graduation_year"])
        rev_list = RevocationList(univ_kp.key_id, size=16384, seq=1, revoked_indices={12, 88})
        signed_rev = rev_list.export_signed(univ_kp.private_key_raw)

        offline_check = verify_sd_credential(
            disclosed_degree, univ_kp.public_key_raw, revocation_list=signed_rev
        )
        assert offline_check["valid"] is True
        assert offline_check["disclosed_claims"] == {
            "degree": "BSc Information Security",
            "graduation_year": 2026,
        }
        assert offline_check["hidden_claims"] == 3

        # 3. SIMULATE FULL NETWORK BLACKOUT (no HTTP servers reachable)
        unreachable_url = "http://127.0.0.1:1"  # Guaranteed connection refused
        r1 = university.send_message(
            recipient_id=min_kp.key_id,
            payload={"event": "degree_issued", "cred_ref": "DEG-2026-001", "sd_jwt": disclosed_degree},
            peer_url=unreachable_url,
            transport=http_transport,
        )
        r2 = university.send_message(
            recipient_id=ver_kp.key_id,
            payload={"event": "revocation_update", "rev_list": signed_rev},
            peer_url=unreachable_url,
            transport=http_transport,
        )
        r3 = ministry.send_message(
            recipient_id=ver_kp.key_id,
            payload={"event": "accreditation_stamp", "cred_ref": "DEG-2026-001", "status": "APPROVED"},
            peer_url=unreachable_url,
            transport=http_transport,
        )

        # All 3 messages must remain safely queued in SQLite WAL outboxes
        assert r1["queued"] is True and r1["delivered"] is False
        assert r2["queued"] is True and r2["delivered"] is False
        assert r3["queued"] is True and r3["delivered"] is False
        assert university.queue.count_outbox("PENDING") == 2
        assert ministry.queue.count_outbox("PENDING") == 1

        # 4. RESTORE NETWORK CONNECTIVITY — start live HTTP servers for all 3 nodes
        u_srv, u_url, _ = _start_node_server(university)
        m_srv, m_url, _ = _start_node_server(ministry)
        v_srv, v_url, _ = _start_node_server(verifier)
        try:
            # Update live peer URLs in node routing tables & outbox
            university.peer_urls[min_kp.key_id] = m_url
            university.peer_urls[ver_kp.key_id] = v_url
            ministry.peer_urls[ver_kp.key_id] = v_url
            ministry.peer_urls[univ_kp.key_id] = u_url
            verifier.peer_urls[univ_kp.key_id] = u_url

            # Clear stale unreachable peer_url on pending rows so node uses updated peer_urls
            university.queue._conn.execute("UPDATE outbox SET peer_url = NULL WHERE status = 'PENDING'")
            university.queue._conn.commit()
            ministry.queue._conn.execute("UPDATE outbox SET peer_url = NULL WHERE status = 'PENDING'")
            ministry.queue._conn.commit()

            # Flush outboxes over live HTTP
            sync_u = university.sync_outbox(transport=http_transport)
            sync_m = ministry.sync_outbox(transport=http_transport)

            assert sync_u["delivered"] == 2 and sync_u["failed"] == 0
            assert sync_m["delivered"] == 1 and sync_m["failed"] == 0
            assert university.queue.count_outbox("PENDING") == 0
            assert ministry.queue.count_outbox("PENDING") == 0

            # Calling sync again produces 0 duplicates
            assert university.sync_outbox(transport=http_transport)["attempted"] == 0

            # Verify exact received counts
            assert len(ministry.queue.list_inbox()) == 1
            assert len(verifier.queue.list_inbox()) == 2

            # 5. AUDIT & MERKLE ROOT CONVERGENCE ACROSS ALL 3 NODES
            assert university.audit_state(raise_on_tamper=True)["integrity_ok"] is True
            assert ministry.audit_state(raise_on_tamper=True)["integrity_ok"] is True
            assert verifier.audit_state(raise_on_tamper=True)["integrity_ok"] is True

            # Exchange canonical audit records across the mesh
            all_records = (
                university.export_audit_records()
                + ministry.export_audit_records()
                + verifier.export_audit_records()
            )
            conv_u = university.sync_audit_entries(all_records)
            conv_m = ministry.sync_audit_entries(all_records)
            conv_v = verifier.sync_audit_entries(all_records)

            assert conv_u["merged_count"] == 3
            assert conv_u["converged_merkle_root"] == conv_m["converged_merkle_root"]
            assert conv_m["converged_merkle_root"] == conv_v["converged_merkle_root"]

            # Verify Inclusion & Consistency proofs on the converged 3-record tree
            dedup = {r["msg_id"]: r for r in all_records}
            ordered = sorted(dedup.values(), key=lambda r: (int(r["timestamp"]), str(r["msg_id"])))
            leaf_bytes = [canonical_json(r) for r in ordered]
            converged_tree = MerkleTree(leaf_bytes)
            assert converged_tree.root_hex() == conv_u["converged_merkle_root"]

            proof_inc = converged_tree.inclusion_proof(1)
            assert verify_inclusion_proof(
                leaf_bytes[1], 1, 3, proof_inc, converged_tree.root_hex()
            ) is True

            proof_cons = converged_tree.consistency_proof(2, 3)
            assert verify_consistency_proof(
                2, 3, converged_tree.root_hex(2), converged_tree.root_hex(3), proof_cons
            ) is True
        finally:
            u_srv.shutdown()
            u_srv.server_close()
            m_srv.shutdown()
            m_srv.server_close()
            v_srv.shutdown()
            v_srv.server_close()
    finally:
        university.close()
        ministry.close()
        verifier.close()
