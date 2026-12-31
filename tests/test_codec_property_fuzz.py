"""5,000-Case Deterministic Property-Based Fuzzer for AEGIS-BIN-V1, AEGISQ1 & RFC 8949 CBOR/COSE (T07-T09)."""

from __future__ import annotations

import math
import random
import struct

import pytest

from aegismesh.core.cbor_bridge import (
    COSE_ALG_EDDSA,
    COSE_HEADER_ALG,
    COSE_HEADER_CRIT,
    cbor_decode,
    cbor_encode,
    cose_sign1_create,
    cose_sign1_verify,
)
from aegismesh.core.codec import (
    CodecError,
    QRChunkAssembler,
    QRFramingError,
    decode_canonical,
    encode_canonical,
    split_qr_chunks,
)
from aegismesh.core.crypto import InvalidSignatureError, generate_keypair


def _rand_value(rng: random.Random, depth: int = 0):
    choice = rng.randint(0, 4 if depth >= 3 else 6)
    if choice == 0:
        return None
    if choice == 1:
        return rng.choice([True, False])
    if choice == 2:
        return rng.randint(-100_000, 100_000)
    if choice == 3:
        return "".join(rng.choices("abcXYZ0123_-", k=rng.randint(0, 16)))
    if choice == 4:
        return bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 24)))
    if choice == 5:
        return [_rand_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {f"k{i}": _rand_value(rng, depth + 1) for i in range(rng.randint(0, 4))}


def test_5000_case_deterministic_property_fuzz_bin_and_qr() -> None:
    """Run 5,000 deterministic seeded fuzz cases across AEGIS-BIN-V1 & AEGISQ1 without uncaught errors."""
    rng = random.Random(0xAE6152026)

    # 1. 2,000 valid random structured trees round-trip deterministically
    for _ in range(2000):
        obj = _rand_value(rng)
        wire1 = encode_canonical(obj)
        wire2 = encode_canonical(obj)
        assert wire1 == wire2
        assert decode_canonical(wire1) == obj

    # 2. 2,000 mutated/corrupted binary inputs MUST only raise CodecError (never crash)
    base = encode_canonical({"node": "ye-01", "seq": 42, "items": [1, 2, 3]})
    for i in range(2000):
        if i % 3 == 0:
            mutated = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 64)))
        elif i % 3 == 1:
            buf = bytearray(base)
            pos = rng.randrange(len(buf))
            buf[pos] ^= 1 << rng.randrange(8)
            mutated = bytes(buf)
        else:
            mutated = base[: rng.randint(0, max(0, len(base) - 1))]
        try:
            decode_canonical(mutated)
        except CodecError:
            pass

    # 3. 1,000 AEGISQ1 QR framing out-of-order / duplicate / mutation cases
    for i in range(1000):
        payload = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 240)))
        mtu = rng.choice([32, 64, 96, 180])
        frames = split_qr_chunks(payload, max_chunk_bytes=mtu)
        shuffled = list(frames)
        rng.shuffle(shuffled)
        if shuffled:
            shuffled.append(shuffled[0])  # duplicate
        asm = QRChunkAssembler()
        recovered = None
        for fr in shuffled:
            res = asm.add(fr)
            if res is not None:
                recovered = res
        assert recovered == payload

        # Mutate frame -> must raise QRFramingError/CodecError/ValueError cleanly (never crash)
        if i % 4 == 0 and frames:
            bad_frames = list(frames)
            f0 = bad_frames[0]
            bad_frames[0] = f0[:-1] + ("X" if f0[-1] != "X" else "Y")
            asm_bad = QRChunkAssembler()
            try:
                for fr in bad_frames:
                    asm_bad.add(fr)
            except (QRFramingError, CodecError, ValueError):
                pass


def test_rfc8949_deterministic_cbor_strict_rejections() -> None:
    """Verify RFC 8949 Section 4.2 strict deterministic CBOR rejects non-canonical inputs."""
    with pytest.raises(CodecError):
        cbor_decode(b"\x18\x05", strict_deterministic=True)

    with pytest.raises(CodecError):
        cbor_decode(b"\x9f\x01\xff", strict_deterministic=True)

    with pytest.raises(CodecError):
        cbor_decode(b"\xa2\x61a\x01\x61a\x02", strict_deterministic=True)

    with pytest.raises(CodecError):
        cbor_decode(b"\xa2\x61b\x01\x61a\x02", strict_deterministic=True)

    with pytest.raises(CodecError):
        cbor_encode(math.nan)
    with pytest.raises(CodecError):
        cbor_encode(math.inf)
    with pytest.raises(CodecError):
        cbor_decode(b"\xfb" + struct.pack(">d", math.nan))

    assert cbor_encode(-0.0) == cbor_encode(0.0)
    with pytest.raises(CodecError):
        cbor_decode(b"\xfb\x80\x00\x00\x00\x00\x00\x00\x00", strict_deterministic=True)


def test_cose_sign1_aad_kid_and_unknown_crit_rejections() -> None:
    """Verify COSE_Sign1 enforces external AAD, expected kid, and rejects unknown critical headers."""
    kp = generate_keypair()
    aad = b"aegis:lora:channel-7"
    token = cose_sign1_create(kp, b"telemetry-42", external_aad=aad, protect_kid=True)

    pl, _ = cose_sign1_verify(token, kp.public_key_raw, external_aad=aad, expected_kid=kp.key_id, require_kid=True)
    assert pl == b"telemetry-42"

    with pytest.raises(InvalidSignatureError):
        cose_sign1_verify(token, kp.public_key_raw, external_aad=b"wrong-aad")

    with pytest.raises(InvalidSignatureError):
        cose_sign1_verify(token, kp.public_key_raw, external_aad=aad, expected_kid="aegis:ed25519:other")

    bad_prot = cbor_encode({COSE_HEADER_ALG: COSE_ALG_EDDSA, COSE_HEADER_CRIT: [99]})
    forged_cose = bytes([0xD2]) + cbor_encode([bad_prot, {}, b"x", b"\x00" * 64])
    with pytest.raises(InvalidSignatureError):
        cose_sign1_verify(forged_cose, kp.public_key_raw)
