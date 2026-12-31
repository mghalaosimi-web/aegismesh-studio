"""Real performance benchmarks for AegisMesh cryptographic kernel and compression."""

from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

# Allow running directly as a script
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from aegismesh.core.crypto import (
    RevocationList,
    canonical_json,
    compress_payload,
    generate_keypair,
    issue_sd_credential,
    present_sd_credential,
    verify_sd_credential,
)
from aegismesh.core.merkle import MerkleTree, verify_inclusion_proof
from tests.benchmarks.bench_revocation_100k import run_100k_revocation_and_quorum_benchmark


def _stats(samples_ms: list[float]) -> dict[str, float]:
    sorted_s = sorted(samples_ms)
    p95_idx = min(len(sorted_s) - 1, int(len(sorted_s) * 0.95))
    mean_ms = statistics.mean(sorted_s)
    return {
        "mean_ms": round(mean_ms, 4),
        "p50_ms": round(statistics.median(sorted_s), 4),
        "p95_ms": round(sorted_s[p95_idx], 4),
        "ops_per_sec": round(1000.0 / mean_ms, 1) if mean_ms > 0 else 0.0,
    }


def run_benchmarks(iterations: int = 500) -> dict[str, object]:
    issuer = generate_keypair()
    claims = {
        "full_name": "Nadia Al-Hammadi",
        "national_id": "YE-19980412-0041",
        "degree": "Bachelor of Science in Computer Engineering",
        "university": "Sana'a University",
        "faculty": "Faculty of Engineering",
        "graduation_year": 2026,
        "gpa": 3.88,
        "honors": "First Class Honours",
    }

    # 1. SD-JWT Issuance latency
    issue_times: list[float] = []
    last_token = ""
    for i in range(iterations):
        t0 = time.perf_counter()
        last_token = issue_sd_credential(
            issuer_keypair=issuer,
            subject_id=f"citizen:ye:{i}",
            claims=claims,
            vct="UniversityDegreeCredential",
            revocation_index=i % 16384,
        )
        issue_times.append((time.perf_counter() - t0) * 1000.0)

    # 2. Selective Disclosure Presentation latency (disclose 3 of 8 claims)
    present_times: list[float] = []
    presented_token = ""
    for _ in range(iterations):
        t0 = time.perf_counter()
        presented_token = present_sd_credential(last_token, ["degree", "university", "graduation_year"])
        present_times.append((time.perf_counter() - t0) * 1000.0)

    # 3. Offline Verification latency (with signed 16,384-bit revocation bitstring)
    rl = RevocationList(issuer.key_id, size=16384, seq=1, revoked_indices={1, 42, 1024, 9001})
    signed_rl = rl.export_signed(issuer.private_key_raw)
    verify_times: list[float] = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        res = verify_sd_credential(presented_token, issuer.public_key_raw, revocation_list=signed_rl)
        assert res["valid"] is True
        verify_times.append((time.perf_counter() - t0) * 1000.0)

    # 4. Payload & Revocation Compression metrics
    exchange_payload = {
        "event": "institutional_credential_sync",
        "issuer": issuer.key_id,
        "batch_id": "BATCH-2026-Q4-001",
        "records": [
            {"ref": f"DEG-2026-{i:04d}", "status": "VERIFIED", "credential": presented_token}
            for i in range(10)
        ],
    }
    raw_bytes = canonical_json(exchange_payload)
    comp_bytes = compress_payload(raw_bytes)
    rev_raw_bits = 16384 // 8
    rev_comp_bytes = len(signed_rl["bitstring_z_b64"].encode("ascii"))

    # 5. Merkle Tree (1,000 leaves) append + proof + verify
    tree = MerkleTree()
    t0 = time.perf_counter()
    leaves = [f"audit-record-{i}".encode("utf-8") for i in range(1000)]
    for leaf in leaves:
        tree.append(leaf)
    merkle_root = tree.root_hex()
    merkle_build_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    proof = tree.inclusion_proof(512)
    assert verify_inclusion_proof(leaves[512], 512, 1000, proof, merkle_root) is True
    merkle_proof_verify_ms = (time.perf_counter() - t1) * 1000.0

    # 6. 100k+ Revocation Compaction & 5-of-7 Witness Quorum Gate (T18)
    rev_100k_quorum = run_100k_revocation_and_quorum_benchmark()

    report = {
        "iterations": iterations,
        "sd_jwt_issuance": _stats(issue_times),
        "sd_jwt_selective_presentation": _stats(present_times),
        "sd_jwt_offline_verification_with_revocation": _stats(verify_times),
        "payload_compression": {
            "raw_bytes": len(raw_bytes),
            "compressed_bytes": len(comp_bytes),
            "reduction_pct": round((1.0 - len(comp_bytes) / len(raw_bytes)) * 100.0, 2),
        },
        "revocation_bitstring_16384_entries": {
            "raw_bitarray_bytes": rev_raw_bits,
            "compressed_b64_bytes": rev_comp_bytes,
            "reduction_pct": round((1.0 - rev_comp_bytes / rev_raw_bits) * 100.0, 2),
        },
        "merkle_1000_leaves": {
            "append_and_root_ms": round(merkle_build_ms, 3),
            "inclusion_proof_and_verify_ms": round(merkle_proof_verify_ms, 4),
            "proof_hashes": len(proof),
        },
        "revocation_100k_and_quorum_5_of_7": rev_100k_quorum,
    }
    return report


if __name__ == "__main__":
    results = run_benchmarks(500)
    print(json.dumps(results, indent=2))
