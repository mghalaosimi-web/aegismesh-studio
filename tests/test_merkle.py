"""Unit tests for RFC 6962 Append-Only Merkle Tree, Inclusion & Consistency Proofs."""

from __future__ import annotations

from aegismesh.core.merkle import (
    MerkleTree,
    verify_consistency_proof,
    verify_inclusion_proof,
)


def test_inclusion_proofs_exhaustive_sizes_1_to_25() -> None:
    for size in range(1, 26):
        leaves = [f"audit-event-{i}".encode("utf-8") for i in range(size)]
        tree = MerkleTree(leaves)
        root = tree.root_hex()
        for idx, leaf in enumerate(leaves):
            proof = tree.inclusion_proof(idx)
            assert verify_inclusion_proof(leaf, idx, size, proof, root) is True
            # Tampering 1 byte in leaf must fail
            tampered_leaf = leaf + b"x"
            assert verify_inclusion_proof(tampered_leaf, idx, size, proof, root) is False
            # Tampering 1 byte in proof (when non-empty) must fail
            if proof:
                bad_proof = list(proof)
                first_hex = bad_proof[0]
                flipped = ("0" if first_hex[0] != "0" else "1") + first_hex[1:]
                bad_proof[0] = flipped
                assert verify_inclusion_proof(leaf, idx, size, bad_proof, root) is False


def test_consistency_proofs_exhaustive_pairs() -> None:
    max_n = 20
    leaves = [f"entry-{i}".encode("utf-8") for i in range(max_n)]
    tree = MerkleTree(leaves)
    roots = {s: tree.root_hex(s) for s in range(1, max_n + 1)}

    for m in range(1, max_n + 1):
        for n in range(m, max_n + 1):
            proof = tree.consistency_proof(m, n)
            assert verify_consistency_proof(m, n, roots[m], roots[n], proof) is True


def test_consistency_proof_detects_fork_or_history_rewrite() -> None:
    leaves_a = [f"event-{i}".encode("utf-8") for i in range(10)]
    tree_a = MerkleTree(leaves_a)
    root_a_5 = tree_a.root_hex(5)

    # Forked tree rewrites historical leaf #2 before growing to size 10
    leaves_b = list(leaves_a)
    leaves_b[2] = b"event-2-TAMPERED"
    tree_b = MerkleTree(leaves_b)
    root_b_10 = tree_b.root_hex(10)

    proof_b = tree_b.consistency_proof(5, 10)
    # Consistency proof from forked tree MUST fail against original root at size 5
    assert verify_consistency_proof(5, 10, root_a_5, root_b_10, proof_b) is False
