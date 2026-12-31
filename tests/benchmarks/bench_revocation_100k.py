"""100,000-Credential Revocation Compaction & 5-of-7 Witness Quorum Benchmark Gate (T18)."""

from __future__ import annotations

import json
import random
import statistics
import time
from typing import Any

from aegismesh.core.crypto import generate_keypair
from aegismesh.core.w3c_status_list import (
    DEFAULT_MIN_ENTRIES,
    decode_bitstring_multibase,
    encode_bitstring_multibase,
    get_status_bit,
    set_status_bit,
)
from aegismesh.core.witness import SignedTreeHead, WitnessNode, verify_sth_quorum


def run_100k_revocation_and_quorum_benchmark() -> dict[str, Any]:
    # 1. 131,072-entry (>= 100k) W3C Bitstring Status List with 1% (1,000) revoked entries
    total_entries = DEFAULT_MIN_ENTRIES  # 131,072 (16,384 raw bytes)
    raw = bytearray(total_entries // 8)
    rng = random.Random(2026)
    revoked_indices = sorted(rng.sample(range(100_000), 1000))
    for idx in revoked_indices:
        set_status_bit(raw, idx, 1, status_size=1)

    t_comp0 = time.perf_counter()
    encoded = encode_bitstring_multibase(bytes(raw), mtime=0)
    comp_ms = round((time.perf_counter() - t_comp0) * 1000.0, 4)

    decoded = decode_bitstring_multibase(encoded)
    assert decoded == bytes(raw)
    comp_ratio_pct = round((1.0 - (len(encoded.encode("ascii")) / len(raw))) * 100.0, 2)

    # Random-access single-status lookup latency (1,000 iterations)
    latencies_ms: list[float] = []
    for idx in revoked_indices:
        t0 = time.perf_counter()
        val = get_status_bit(decoded, idx, status_size=1)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        assert val == 1
    latencies_ms.sort()
    p95_lookup_ms = round(latencies_ms[int(len(latencies_ms) * 0.95)], 5)
    assert p95_lookup_ms < 0.5, f"Lookup p95 {p95_lookup_ms}ms exceeded 0.5ms SLA"

    # 2. 5-of-7 Witness Quorum STH Verification latency (100 iterations)
    origin = generate_keypair()
    witnesses = [generate_keypair() for _ in range(7)]
    sth = SignedTreeHead.create(
        log_id=origin.key_id,
        tree_size=5000,
        merkle_root="c" * 64,
        origin_keypair=origin,
        timestamp=1_798_700_000,
    )
    for w in witnesses[:5]:
        node = WitnessNode(w)
        wid, sig_b64 = node.cosign(sth, origin.public_key_raw)
        sth = sth.with_witness_sig(wid, sig_b64)

    witness_pubkeys = {w.key_id: w.public_key_raw for w in witnesses}
    q_lat: list[float] = []
    for _ in range(100):
        t0 = time.perf_counter()
        valid_count = verify_sth_quorum(
            sth,
            origin.public_key_raw,
            witness_pubkeys,
            threshold=5,
        )
        q_lat.append((time.perf_counter() - t0) * 1000.0)
        assert valid_count == 5
    q_lat.sort()

    return {
        "revocation_entries": total_entries,
        "revoked_count": len(revoked_indices),
        "raw_bytes": len(raw),
        "encoded_multibase_bytes": len(encoded),
        "compression_reduction_pct": comp_ratio_pct,
        "compress_ms": comp_ms,
        "lookup_p95_ms": p95_lookup_ms,
        "quorum_5_of_7_mean_ms": round(statistics.mean(q_lat), 4),
        "quorum_5_of_7_p95_ms": round(q_lat[int(len(q_lat) * 0.95)], 4),
    }


if __name__ == "__main__":
    print(json.dumps(run_100k_revocation_and_quorum_benchmark(), indent=2))
