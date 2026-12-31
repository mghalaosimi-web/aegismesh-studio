"""Enterprise v2.0.0 Chaos, Red-Team & Standards Verification Suite."""

from __future__ import annotations

import gzip
import io
import json
import random
import urllib.error
import urllib.request
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from aegismesh.cli import main as cli_main
from aegismesh.core.lora_sms_framer import (
    FrameCrcError,
    FragmentReassembler,
    ReassemblyCapacityError,
    ReassemblyConflictError,
    ReassemblyIntegrityError,
    TransportProfile,
    crc32c,
    decode_frame,
    encode_frame,
    fragment_message,
)
from aegismesh.core.sbom_manifest import (
    DigestMismatchError,
    ExtraFileError,
    ManifestFormatError,
    MissingFileError,
    SignatureVerificationError,
    UntrustedKeyError,
    generate_release_manifest,
    key_id_from_public_key,
    verify_release_manifest,
)
from aegismesh.core.signer_hsm import (
    AlgorithmPinningError,
    HMACSHA512SimBackend,
    KeyAlgorithm,
    KeyExpiredError,
    MockPKCS11HSMBridge,
    PQHybridSignerEnvelope,
    SessionAuthError,
    SoftwareEd25519Signer,
)
from aegismesh.core.telemetry_server import (
    DefaultTelemetryProvider,
    RateLimitConfig,
    ServerConfig,
    TelemetryHTTPServer,
)
from aegismesh.core.w3c_status_list import (
    DEFAULT_MIN_ENTRIES,
    RevocationCheckpoint,
    StatusCode2Bit,
    StatusIndexOutOfRangeError,
    StatusListZipBombError,
    StatusPurpose,
    StatusPurposeMismatchError,
    checkpoint_to_w3c_credential,
    decode_bitstring_multibase,
    encode_bitstring_multibase,
    get_status_bit,
    set_status_bit,
    verify_w3c_credential_proof,
    w3c_credential_to_checkpoint,
)


def test_hsm_pin_lockout_session_expiry_and_key_expiry() -> None:
    hsm = MockPKCS11HSMBridge(slot_id=1, user_pin="994411", so_pin="SO-ADMIN", max_pin_attempts=3)
    sess = hsm.open_session()

    # Signing before login MUST fail closed
    with pytest.raises(SessionAuthError):
        hsm.sign(b"blocked")

    # 3 wrong PINs lock out the slot
    for _ in range(3):
        with pytest.raises(SessionAuthError):
            hsm.login(sess, "000000")
    # Even the valid PIN is now rejected due to lockout
    with pytest.raises(SessionAuthError):
        hsm.login(sess, "994411")

    # Fresh HSM slot: login, generate non-extractable key with expiry, sign & verify
    hsm2 = MockPKCS11HSMBridge(slot_id=2, user_pin="123456", so_pin="SO-99")
    s2 = hsm2.open_session()
    hsm2.login(s2, "123456")
    now = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
    meta = hsm2.generate_ed25519_key("gov-root", expires_at=now + timedelta(days=5))
    assert meta.extractable is False
    assert meta.is_hardware_backed is True

    alerts = hsm2.get_expiry_alerts(now=now)
    assert len(alerts) == 1 and alerts[0].severity == "CRITICAL"

    sig = hsm2.sign(b"sovereign-doc", now=now)
    assert hsm2.verify(b"sovereign-doc", sig) is True
    assert hsm2.audit_count >= 4

    # Expired key MUST fail closed
    with pytest.raises(KeyExpiredError):
        hsm2.sign(b"too-late", now=now + timedelta(days=6))

    # Logout MUST invalidate signing
    hsm2.logout(s2)
    with pytest.raises(SessionAuthError):
        hsm2.sign(b"after-logout", now=now)


def test_pq_hybrid_composite_sign_verify_and_downgrade_defense() -> None:
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    signer = SoftwareEd25519Signer.from_raw_seed(seed)
    pq_sim = HMACSHA512SimBackend.derive_from_ed25519_seed(seed)
    hybrid = PQHybridSignerEnvelope(
        signer,
        pq_sim,
        pinned_alg=KeyAlgorithm.ML_DSA_44_ED25519_SIM,
    )

    msg = b"aegismesh:v2:test-payload"
    env = hybrid.sign_envelope(msg)
    assert hybrid.verify_envelope(msg, env, allowed_algs=frozenset({KeyAlgorithm.ML_DSA_44_ED25519_SIM})) is True

    # Strict algorithm pinning blocks downgrade to classical EdDSA
    with pytest.raises(AlgorithmPinningError):
        hybrid.verify_envelope(msg, env, allowed_algs=frozenset({KeyAlgorithm.ED25519}))

    # Production PQ requirement blocks simulation backend
    with pytest.raises(AlgorithmPinningError):
        hybrid.verify_envelope(
            msg,
            env,
            allowed_algs=frozenset({KeyAlgorithm.ML_DSA_44_ED25519_SIM}),
            require_production_pq=True,
        )

    # Flipping 1 char in PQ companion signature MUST fail AND-verification
    bad_pq = ("A" if env.pq_sig_b64u[0] != "A" else "B") + env.pq_sig_b64u[1:]
    tampered = replace(env, pq_sig_b64u=bad_pq)
    assert hybrid.verify_envelope(msg, tampered, allowed_algs=frozenset({KeyAlgorithm.ML_DSA_44_ED25519_SIM})) is False


def test_w3c_bitstring_status_list_roundtrip_zipbomb_and_eidas() -> None:
    signer = SoftwareEd25519Signer()
    buf = bytearray(DEFAULT_MIN_ENTRIES // 8)  # 16,384 bytes (131,072 1-bit entries)
    for idx in (0, 7, 8, 42, 131_071):
        set_status_bit(buf, idx, 1, status_size=1)
    assert buf[0] == 0x81 and buf[1] == 0x80 and buf[16383] == 0x01

    cp = RevocationCheckpoint(
        checkpoint_id="cp-1",
        issuer="did:aegis:ministry",
        status_purpose=StatusPurpose.REVOCATION,
        status_size=1,
        total_entries=DEFAULT_MIN_ENTRIES,
        bitstring_raw=bytes(buf),
        issued_at=datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc),
    )
    cred = checkpoint_to_w3c_credential(cp, credential_id="https://gov.example/status/1", signer=signer)
    assert verify_w3c_credential_proof(cred, signer) is True

    decoded = w3c_credential_to_checkpoint(cred, expected_purpose=StatusPurpose.REVOCATION)
    assert get_status_bit(decoded.bitstring_raw, 42, status_size=1) == 1
    assert get_status_bit(decoded.bitstring_raw, 43, status_size=1) == 0

    # Purpose mismatch fails closed
    with pytest.raises(StatusPurposeMismatchError):
        w3c_credential_to_checkpoint(cred, expected_purpose=StatusPurpose.SUSPENSION)

    # eIDAS 2.0 ARF mdoc-revocation-only forbids suspension
    mdoc_bad = RevocationCheckpoint(
        checkpoint_id="cp-mdoc",
        issuer="did:aegis:mdoc",
        status_purpose=StatusPurpose.SUSPENSION,
        status_size=1,
        total_entries=DEFAULT_MIN_ENTRIES,
        bitstring_raw=bytes(buf),
        issued_at=datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc),
        eidas_credential_profile="mdoc-revocation-only",
    )
    with pytest.raises(StatusPurposeMismatchError):
        checkpoint_to_w3c_credential(mdoc_bad, credential_id="https://gov.example/status/mdoc")

    # 2-bit status list roundtrip
    buf2 = bytearray((DEFAULT_MIN_ENTRIES * 2) // 8)
    set_status_bit(buf2, 0, StatusCode2Bit.VALID, status_size=2)
    set_status_bit(buf2, 1, StatusCode2Bit.REVOKED, status_size=2)
    set_status_bit(buf2, 2, StatusCode2Bit.SUSPENDED, status_size=2)
    assert get_status_bit(bytes(buf2), 2, status_size=2) == StatusCode2Bit.SUSPENDED

    with pytest.raises(StatusIndexOutOfRangeError):
        get_status_bit(bytes(buf), DEFAULT_MIN_ENTRIES, status_size=1)

    # Zip-bomb defense: 6 MiB of zeros compresses tiny, MUST abort at 4 MiB cap
    bomb_encoded = encode_bitstring_multibase(b"\x00" * (6 * 1024 * 1024))
    with pytest.raises(StatusListZipBombError):
        decode_bitstring_multibase(bomb_encoded, max_decompressed_bytes=4 * 1024 * 1024)


def test_lora_sms_framer_crc32c_out_of_order_and_chaos() -> None:
    assert crc32c(b"123456789") == 0xE3069283
    payload = b"AEGISMESH-SOVEREIGN-RELIEF-SYNC-PAYLOAD-" * 30  # 1,200 bytes

    for profile, max_wire in (
        (TransportProfile.LORA_222_RAW, 222),
        (TransportProfile.SMS_160_RAW, 160),
        (TransportProfile.SMS_140_RAW, 140),
        (TransportProfile.SMS_160_B64, 160),
    ):
        frames = fragment_message(payload, profile)
        assert all(len(f) <= max_wire for f in frames)

        # Out-of-order shuffled delivery + duplicate fragment
        rng = random.Random(0xAE615)
        shuffled = list(frames)
        rng.shuffle(shuffled)
        shuffled.insert(1, shuffled[0])  # duplicate

        reasm = FragmentReassembler()
        recovered = None
        for raw in shuffled:
            res = reasm.ingest(raw)
            if res is not None:
                recovered = res
        assert recovered == payload
        assert reasm.stats()["duplicates_ignored"] >= 1

    # 1-bit flip triggers FrameCrcError
    lora_frames = fragment_message(b"integrity-check", TransportProfile.LORA_222_RAW)
    corrupted = bytearray(lora_frames[0])
    corrupted[-5] ^= 0x01
    with pytest.raises(FrameCrcError):
        decode_frame(bytes(corrupted))

    # Conflicting payload for same (msg_id, frag_idx) raises ReassemblyConflictError
    big_frames = fragment_message(b"A" * 500, TransportProfile.LORA_222_RAW, msg_id=b"12345678")
    f0 = decode_frame(big_frames[0])
    forged_f0 = encode_frame(
        type(f0)(
            version=f0.version,
            flags=f0.flags,
            profile=f0.profile,
            msg_id=f0.msg_id,
            frag_idx=f0.frag_idx,
            frag_total=f0.frag_total,
            payload=b"B" * len(f0.payload),
            crc32c=0,
        )
    )
    reasm2 = FragmentReassembler()
    reasm2.ingest(big_frames[0])
    with pytest.raises(ReassemblyConflictError):
        reasm2.ingest(forged_f0)

    # Capacity flood protection
    tiny_reasm = FragmentReassembler(max_inflight_messages=2)
    for i in range(2):
        fr = fragment_message(b"X" * 400, TransportProfile.LORA_222_RAW, msg_id=f"msg0000{i}".encode())
        tiny_reasm.ingest(fr[0])
    with pytest.raises(ReassemblyCapacityError):
        fr3 = fragment_message(b"X" * 400, TransportProfile.LORA_222_RAW, msg_id=b"msg00009")
        tiny_reasm.ingest(fr3[0])


def test_sbom_manifest_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "aegismesh").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "aegismesh" / "core.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "tests" / "test_core.py").write_text("assert True\n", encoding="utf-8")

    key = Ed25519PrivateKey.generate()
    pub = key.public_key()
    kid = key_id_from_public_key(pub)
    out_dir = tmp_path / "dist"

    arts1 = generate_release_manifest(repo, out_dir, key, release_version="2.0.0", source_date_epoch=0)
    snap1 = {p.name: p.read_bytes() for p in (arts1.manifest_path, arts1.sig_path, arts1.bom_path, arts1.sums_path)}

    # Deterministic rebuild MUST be byte-for-byte identical
    arts2 = generate_release_manifest(repo, out_dir, key, release_version="2.0.0", source_date_epoch=0)
    snap2 = {p.name: p.read_bytes() for p in (arts2.manifest_path, arts2.sig_path, arts2.bom_path, arts2.sums_path)}
    assert snap1 == snap2

    vr = verify_release_manifest(repo, out_dir, {kid: pub}, reject_extra_files=True)
    assert vr.ok is True and vr.file_count == 2

    # Untrusted key rejected
    other_pub = Ed25519PrivateKey.generate().public_key()
    with pytest.raises(UntrustedKeyError):
        verify_release_manifest(repo, out_dir, {key_id_from_public_key(other_pub): other_pub})

    # 1-byte source tamper detected
    (repo / "aegismesh" / "core.py").write_text("VALUE = 2\n", encoding="utf-8")
    with pytest.raises(DigestMismatchError):
        verify_release_manifest(repo, out_dir, {kid: pub})
    (repo / "aegismesh" / "core.py").write_text("VALUE = 1\n", encoding="utf-8")

    # Shadow backdoor file detected
    (repo / "aegismesh" / "backdoor.py").write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(ExtraFileError):
        verify_release_manifest(repo, out_dir, {kid: pub}, reject_extra_files=True)
    (repo / "aegismesh" / "backdoor.py").unlink()

    # Deleted file detected
    (repo / "tests" / "test_core.py").unlink()
    with pytest.raises(MissingFileError):
        verify_release_manifest(repo, out_dir, {kid: pub})
    (repo / "tests" / "test_core.py").write_text("assert True\n", encoding="utf-8")

    # Detached signature flip detected
    sig_orig = arts1.sig_path.read_bytes()
    arts1.sig_path.write_bytes(bytes([sig_orig[0] ^ 0xFF]) + sig_orig[1:])
    with pytest.raises(SignatureVerificationError):
        verify_release_manifest(repo, out_dir, {kid: pub})
    arts1.sig_path.write_bytes(sig_orig)

    # Non-canonical pretty-printed JSON rejected
    pretty = json.dumps(json.loads(snap1["RELEASE_MANIFEST.json"]), indent=2).encode("utf-8")
    arts1.manifest_path.write_bytes(pretty)
    with pytest.raises(ManifestFormatError):
        verify_release_manifest(repo, out_dir, {kid: pub})


def test_telemetry_server_endpoints_read_only_and_rate_limit() -> None:
    provider = DefaultTelemetryProvider(service_version="2.0.0")
    provider.set_status_entries([{"idx": 1, "status": "revoked"}, {"idx": 2, "status": "valid"}], seq=9)
    cfg = ServerConfig(
        host="127.0.0.1",
        port=0,
        rate_limit=RateLimitConfig(requests_per_second=1.0, burst_capacity=6, global_rps=100.0, global_burst=100),
    )
    srv = TelemetryHTTPServer(cfg, provider)
    srv.start_background()
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"
    try:
        with urllib.request.urlopen(f"{base}/healthz", timeout=3) as r:
            assert r.status == 200
            assert json.loads(r.read())["version"] == "2.0.0"

        with urllib.request.urlopen(f"{base}/readyz", timeout=3) as r:
            assert r.status == 200
            assert json.loads(r.read())["status"] == "ready"

        with urllib.request.urlopen(f"{base}/metrics/prometheus", timeout=3) as r:
            text = r.read().decode("utf-8")
            assert "# TYPE aegismesh_http_requests_total counter" in text

        with urllib.request.urlopen(f"{base}/metrics/otlp", timeout=3) as r:
            otlp = json.loads(r.read())
            assert "resourceMetrics" in otlp

        with urllib.request.urlopen(f"{base}/v2/status-list?offset=0&limit=1", timeout=3) as r:
            sl = json.loads(r.read())
            assert sl["seq"] == 9 and len(sl["entries"]) == 1

        # POST rejected with 405 Method Not Allowed
        req_post = urllib.request.Request(f"{base}/healthz", data=b"{}", method="POST")
        with pytest.raises(urllib.error.HTTPError) as exc_405:
            urllib.request.urlopen(req_post, timeout=3)
        assert exc_405.value.code == 405

        # Exhaust burst -> 429 Too Many Requests
        got_429 = False
        for _ in range(10):
            try:
                urllib.request.urlopen(f"{base}/healthz", timeout=3).read()
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    got_429 = True
                    break
        assert got_429 is True
    finally:
        srv.stop()


def test_cli_v2_doctor_metrics_and_sbom(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["doctor"]) == 0
    doc_out = json.loads(capsys.readouterr().out)
    assert doc_out["status"] == "pass"

    assert cli_main(["metrics", "--format", "otlp"]) == 0
    met_out = json.loads(capsys.readouterr().out)
    assert "resourceMetrics" in met_out

    key_file = tmp_path / "rel.key.json"
    assert cli_main(["keygen", "--out", str(key_file)]) == 0
    capsys.readouterr()

    mini_repo = tmp_path / "mini"
    (mini_repo / "aegismesh").mkdir(parents=True)
    (mini_repo / "aegismesh" / "__init__.py").write_text('__version__ = "2.0.0"\n', encoding="utf-8")
    out_sbom = tmp_path / "out-sbom"
    assert cli_main(["sbom", "--source-root", str(mini_repo), "--output-dir", str(out_sbom), "--sign-key", str(key_file)]) == 0
    capsys.readouterr()
    assert cli_main(["sbom", "--source-root", str(mini_repo), "--output-dir", str(out_sbom), "--sign-key", str(key_file), "--verify"]) == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["ok"] is True
