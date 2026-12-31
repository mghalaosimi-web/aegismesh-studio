"""Wire-Profile Benchmark Suite: LoRa SF12, SMS GSM-7, QR v10-L & COSE_Sign1 vs SD-JWT (T11)."""

from __future__ import annotations

import json
import time
from typing import Any

from aegismesh.core.cbor_bridge import cbor_encode, cose_sign1_create, cose_sign1_verify
from aegismesh.core.codec import QRChunkAssembler, split_qr_chunks
from aegismesh.core.crypto import generate_keypair, issue_sd_credential

WIRE_PROFILES: dict[str, dict[str, int]] = {
    "lora_sf12": {"chunk_bytes": 32},
    "sms_gsm7": {"chunk_bytes": 96},
    "qr_v10_l": {"chunk_bytes": 180},
}


def run_wire_profile_benchmarks() -> dict[str, Any]:
    kp = generate_keypair()
    claims = {
        "degree": "B.Sc. Computer Science",
        "university": "Sana'a University",
        "gpa": 3.92,
        "year": 2026,
    }
    sd_jwt = issue_sd_credential(kp, subject_id="citizen:ye:2026-042", claims=claims, ttl_seconds=3600)
    sd_jwt_bytes = len(sd_jwt.encode("utf-8"))

    cbor_payload = cbor_encode({"sub": "citizen:ye:2026-042", **claims})
    cose_wire = cose_sign1_create(kp, cbor_payload, external_aad=b"aegis:wire:v2", protect_kid=True)
    verified_pl, _ = cose_sign1_verify(cose_wire, kp.public_key_raw, external_aad=b"aegis:wire:v2")
    assert verified_pl == cbor_payload

    savings_pct = round((1.0 - (len(cose_wire) / sd_jwt_bytes)) * 100.0, 2)
    assert savings_pct >= 25.0, f"Expected >=25% wire savings, got {savings_pct}%"

    profiles_report: dict[str, Any] = {}
    for name, cfg in WIRE_PROFILES.items():
        t0 = time.perf_counter()
        frames = split_qr_chunks(cose_wire, max_chunk_bytes=cfg["chunk_bytes"])
        asm = QRChunkAssembler()
        recovered = None
        for fr in frames:
            res = asm.add(fr)
            if res is not None:
                recovered = res
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        assert recovered == cose_wire
        max_len = max(len(f) for f in frames)
        if name == "sms_gsm7":
            assert max_len <= 156, f"SMS GSM-7 frame exceeded 156 chars: {max_len}"
        profiles_report[name] = {
            "chunk_bytes": cfg["chunk_bytes"],
            "frame_count": len(frames),
            "max_frame_chars": max_len,
            "roundtrip_ms": elapsed_ms,
        }

    return {
        "sd_jwt_bytes": sd_jwt_bytes,
        "cose_sign1_bytes": len(cose_wire),
        "wire_savings_pct": savings_pct,
        "profiles": profiles_report,
    }


if __name__ == "__main__":
    print(json.dumps(run_wire_profile_benchmarks(), indent=2))
