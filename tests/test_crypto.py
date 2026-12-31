"""Unit tests for Ed25519 crypto, SD-JWT selective disclosure, compression, and offline revocation."""

from __future__ import annotations

import time
import zlib

import pytest

from aegismesh.core.crypto import (
    COMPRESSION_MAGIC,
    DecompressionError,
    ExpiredCredentialError,
    InvalidSignatureError,
    KeyPair,
    RevocationList,
    RevokedCredentialError,
    compress_payload,
    decompress_payload,
    generate_keypair,
    issue_sd_credential,
    present_sd_credential,
    sign_bytes,
    verify_bytes,
    verify_sd_credential,
)


def test_ed25519_keygen_sign_verify_roundtrip() -> None:
    kp = generate_keypair()
    assert kp.key_id.startswith("aegis:ed25519:")
    assert len(kp.private_key_raw) == 32
    assert len(kp.public_key_raw) == 32

    restored = KeyPair.from_dict(kp.to_dict(include_private=True))
    assert restored == kp

    msg = b"sovereign-data-exchange-payload"
    sig = sign_bytes(kp.private_key_raw, msg)
    assert len(sig) == 64
    assert verify_bytes(kp.public_key_raw, msg, sig) is True
    assert verify_bytes(kp.public_key_raw, msg + b"!", sig) is False


def test_selective_disclosure_hides_omitted_claims() -> None:
    issuer = generate_keypair()
    claims = {
        "full_name": "Tariq Al-Mansoor",
        "national_id": "YE-0102030405",
        "degree": "BSc Computer Science",
        "university": "Sana'a University",
        "gpa": 3.85,
    }
    full_token = issue_sd_credential(
        issuer_keypair=issuer,
        subject_id="citizen:ye:0102030405",
        claims=claims,
        vct="UniversityDegreeCredential",
        revocation_index=17,
    )

    # Holder discloses only degree & university; hides national_id, full_name, gpa
    presentation = present_sd_credential(full_token, ["degree", "university"])
    assert "YE-0102030405" not in presentation
    assert "Tariq" not in presentation

    verified = verify_sd_credential(presentation, issuer.public_key_raw)
    assert verified["valid"] is True
    assert verified["disclosed_claims"] == {
        "degree": "BSc Computer Science",
        "university": "Sana'a University",
    }
    assert verified["total_claims"] == 5
    assert verified["hidden_claims"] == 3


def test_single_byte_tamper_rejected() -> None:
    issuer = generate_keypair()
    token = issue_sd_credential(
        issuer_keypair=issuer,
        subject_id="citizen:ye:111",
        claims={"degree": "MSc Cybersecurity", "honors": True},
    )
    jwt_part, disc1, disc2, _ = token.split("~")
    h, p, s = jwt_part.split(".")

    def flip_one_char(segment: str) -> str:
        c = "A" if segment[5] != "A" else "B"
        return segment[:5] + c + segment[6:]

    # 1. Tamper 1 byte in header
    with pytest.raises(InvalidSignatureError):
        verify_sd_credential(f"{flip_one_char(h)}.{p}.{s}~{disc1}~{disc2}~", issuer.public_key_raw)

    # 2. Tamper 1 byte in payload
    with pytest.raises(InvalidSignatureError):
        verify_sd_credential(f"{h}.{flip_one_char(p)}.{s}~{disc1}~{disc2}~", issuer.public_key_raw)

    # 3. Tamper 1 byte in signature
    with pytest.raises(InvalidSignatureError):
        verify_sd_credential(f"{h}.{p}.{flip_one_char(s)}~{disc1}~{disc2}~", issuer.public_key_raw)

    # 4. Tamper 1 byte in disclosure
    with pytest.raises(InvalidSignatureError):
        verify_sd_credential(f"{h}.{p}.{s}~{flip_one_char(disc1)}~{disc2}~", issuer.public_key_raw)


def test_offline_revocation_bitstring_active_revoked_and_tampered() -> None:
    issuer = generate_keypair()
    active_token = issue_sd_credential(
        issuer, "citizen:1", {"role": "engineer"}, revocation_index=10
    )
    revoked_token = issue_sd_credential(
        issuer, "citizen:2", {"role": "engineer"}, revocation_index=42
    )

    rl = RevocationList(issuer_id=issuer.key_id, size=16384, seq=3, revoked_indices={42, 999})
    signed_rl = rl.export_signed(issuer.private_key_raw)

    # Active credential passes offline verification
    res = verify_sd_credential(active_token, issuer.public_key_raw, revocation_list=signed_rl)
    assert res["valid"] is True
    assert res["revocation_checked"] is True

    # Revoked credential is rejected offline
    with pytest.raises(RevokedCredentialError):
        verify_sd_credential(revoked_token, issuer.public_key_raw, revocation_list=signed_rl)

    # Tampered revocation list sequence/signature is rejected
    tampered_rl = dict(signed_rl)
    tampered_rl["seq"] = 999
    with pytest.raises(InvalidSignatureError):
        verify_sd_credential(active_token, issuer.public_key_raw, revocation_list=tampered_rl)


def test_expired_credential_rejected() -> None:
    issuer = generate_keypair()
    past = int(time.time()) - 7200
    token = issue_sd_credential(issuer, "citizen:old", {"k": "v"}, ttl_seconds=60, iat=past)
    with pytest.raises(ExpiredCredentialError):
        verify_sd_credential(token, issuer.public_key_raw)


def test_compression_and_decompression_bomb_rejected() -> None:
    raw = (b'{"record":"sovereign-mesh-audit-entry","status":"verified"}' * 50)
    comp = compress_payload(raw)
    assert comp.startswith(COMPRESSION_MAGIC)
    assert len(comp) < len(raw) * 0.15
    assert decompress_payload(comp) == raw

    # Construct a 5 MiB zero-filled zlib bomb (compresses to ~5 KB)
    bomb = COMPRESSION_MAGIC + zlib.compress(b"\x00" * (5 * 1024 * 1024), level=9)
    with pytest.raises(DecompressionError):
        decompress_payload(bomb, max_bytes=1024 * 1024)
