"""Property-based fuzzing for AEGIS-BIN-V1 / AEGISQ1 and RFC 8949 CBOR / RFC 9052 COSE_Sign1 tests."""

from __future__ import annotations

import random
import string
from typing import Any

import pytest

from aegismesh.core.cbor_bridge import (
    cbor_decode,
    cbor_encode,
    cose_sign1_create,
    cose_sign1_verify,
)
from aegismesh.core.codec import (
    CodecError,
    DEFAULT_MAX_DEPTH,
    DepthLimitError,
    QRChunkAssembler,
    QRFramingError,
    SizeLimitError,
    decode_canonical,
    encode_canonical,
    split_qr_chunks,
)
from aegismesh.core.crypto import InvalidSignatureError, canonical_json, generate_keypair


def _gen_random_value(rng: random.Random, depth: int = 0) -> Any:
    if depth >= 4:
        choices = ["none", "bool", "int", "float", "str", "bytes"]
    else:
        choices = ["none", "bool", "int", "bigint", "float", "str", "bytes", "list", "dict"]
    kind = rng.choice(choices)
    if kind == "none":
        return None
    if kind == "bool":
        return rng.choice([True, False])
    if kind == "int":
        return rng.randint(-10**12, 10**12)
    if kind == "bigint":
        return rng.choice([-1, 1]) * (1 << rng.randint(65, 140))
    if kind == "float":
        return round(rng.uniform(-1e6, 1e6), 4)
    if kind == "str":
        alphabet = string.ascii_letters + string.digits + "أبجدهوز_-:/ "
        return "".join(rng.choices(alphabet, k=rng.randint(0, 24)))
    if kind == "bytes":
        return rng.randbytes(rng.randint(0, 32))
    if kind == "list":
        return [_gen_random_value(rng, depth + 1) for _ in range(rng.randint(0, 5))]
    # dict
    out: dict[str, Any] = {}
    for _ in range(rng.randint(0, 5)):
        k = "".join(rng.choices(string.ascii_lowercase + string.digits, k=rng.randint(1, 8)))
        out[k] = _gen_random_value(rng, depth + 1)
    return out


def test_property_based_fuzz_500_random_trees_roundtrip_and_determinism() -> None:
    rng = random.Random(20261231)
    for i in range(500):
        val = _gen_random_value(rng)
        raw = encode_canonical(val, compress=(i % 2 == 0))
        assert decode_canonical(raw) == val

        # Dict key-order independence determinism check
        if isinstance(val, dict) and len(val) > 1:
            items = list(val.items())
            rng.shuffle(items)
            shuffled = dict(items)
            assert encode_canonical(val, compress=False) == encode_canonical(shuffled, compress=False)


def test_corrupted_random_binary_fuzz_1000_inputs_only_controlled_codec_error() -> None:
    rng = random.Random(9001)
    valid_sample = encode_canonical({"id": "node-1", "seq": 7, "tags": ["a", "b"], "bin": b"\x00\xff"}, compress=True)

    for i in range(1000):
        if i % 3 == 0:
            # Pure random garbage
            blob = rng.randbytes(rng.randint(0, 96))
        elif i % 3 == 1:
            # Random 1-to-3 byte mutations inside valid frame
            buf = bytearray(valid_sample)
            for _ in range(rng.randint(1, 3)):
                idx = rng.randrange(len(buf))
                buf[idx] ^= rng.randint(1, 255)
            blob = bytes(buf)
        else:
            # Random truncation
            blob = valid_sample[: rng.randrange(len(valid_sample))]

        try:
            decode_canonical(blob)
        except CodecError:
            pass  # Expected controlled rejection (includes DepthLimitError / SizeLimitError)


def test_qr_framing_fuzz_sms_and_lora_mtus_and_conflict_rejection() -> None:
    rng = random.Random(4242)
    for mtu in (32, 64, 96, 180):
        payload = rng.randbytes(rng.randint(50, 600))
        chunks = split_qr_chunks(payload, max_chunk_bytes=mtu)
        # Verify SMS GSM-7 single-segment fit when mtu == 96
        if mtu == 96:
            assert all(len(c) <= 160 for c in chunks)

        shuffled = list(chunks)
        rng.shuffle(shuffled)
        asm = QRChunkAssembler()
        result = None
        for ch in shuffled:
            result = asm.add(ch)
        assert result == payload
        assert asm.missing_indices == []

    # Conflicting duplicate chunk must raise QRFramingError
    c1 = split_qr_chunks(b"A" * 100, max_chunk_bytes=40, frame_id="deadbeef1234")
    c2 = split_qr_chunks(b"B" * 100, max_chunk_bytes=40, frame_id="deadbeef1234")
    asm_bad = QRChunkAssembler()
    asm_bad.add(c1[0])
    with pytest.raises(QRFramingError):
        asm_bad.add(c2[0])


def test_cbor_deterministic_roundtrip_and_cose_sign1_ed25519_lora_compactness() -> None:
    kp = generate_keypair()
    claims = {
        "iss": kp.key_id,
        "sub": "citizen:ye:20260001",
        "deg": "BSc InfoSec",
        "yr": 2026,
        "gpa": 3.92,
        "rev": 5,
        "ok": True,
        "nil": None,
        "neg": -42,
        "raw": b"\xde\xad\xbe\xef",
    }
    cbor_bytes = cbor_encode(claims)
    assert cbor_decode(cbor_bytes) == claims

    # Verify CBOR is more compact than canonical JSON for JSON-serializable claims
    json_comparable = {k: v for k, v in claims.items() if not isinstance(v, bytes)}
    assert len(cbor_encode(json_comparable)) < len(canonical_json(json_comparable))

    # RFC 9052 COSE_Sign1 Ed25519 sign + verify
    aad = b"aegis:lora:v1"
    cose_msg = cose_sign1_create(kp, cbor_bytes, external_aad=aad)
    verified_payload, unprot = cose_sign1_verify(cose_msg, kp.public_key_raw, external_aad=aad)
    assert verified_payload == cbor_bytes
    assert cbor_decode(verified_payload) == claims
    assert unprot[4] == kp.key_id.encode("utf-8")

    # Wrong AAD MUST fail
    with pytest.raises(InvalidSignatureError):
        cose_sign1_verify(cose_msg, kp.public_key_raw, external_aad=b"wrong-aad")

    # 1-byte tamper in COSE_Sign1 MUST fail
    tampered = bytearray(cose_msg)
    tampered[-10] ^= 0x01
    with pytest.raises((InvalidSignatureError, CodecError)):
        cose_sign1_verify(bytes(tampered), kp.public_key_raw, external_aad=aad)

    # CBOR nesting bomb MUST raise DepthLimitError
    deep_cbor = b"\x81" * (DEFAULT_MAX_DEPTH + 4) + b"\x00"
    with pytest.raises(DepthLimitError):
        cbor_decode(deep_cbor)
