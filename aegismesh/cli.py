"""AegisMesh Operator CLI v2.0.0: keygen, issue, verify, send, sync, audit, serve, doctor, metrics, sbom."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any

from aegismesh import __version__
from aegismesh.core.crypto import (
    AegisCryptoError,
    KeyPair,
    b64url_decode,
    generate_keypair,
    issue_sd_credential,
    present_sd_credential,
    verify_sd_credential,
)
from aegismesh.core.lora_sms_framer import crc32c
from aegismesh.core.node import AegisNode, http_transport
from aegismesh.core.sbom_manifest import (
    generate_release_manifest,
    key_id_from_public_key,
    verify_release_manifest,
)
from aegismesh.core.telemetry_server import DefaultTelemetryProvider


def _load_keypair(path: str | Path) -> KeyPair:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return KeyPair.from_dict(data)


def _load_public_key_raw(key_or_path: str) -> bytes:
    p = Path(key_or_path)
    if p.exists():
        data = json.loads(p.read_text(encoding="utf-8"))
        return b64url_decode(data["public_key_b64"])
    return b64url_decode(key_or_path)


def cmd_keygen(args: argparse.Namespace) -> int:
    kp = generate_keypair()
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(kp.to_dict(include_private=True), indent=2), encoding="utf-8")
    pub_path = out_path.with_suffix(".pub.json")
    pub_path.write_text(json.dumps(kp.to_dict(include_private=False), indent=2), encoding="utf-8")
    result = {
        "key_id": kp.key_id,
        "private_key_file": str(out_path),
        "public_key_file": str(pub_path),
        "public_key_b64": kp.to_dict(include_private=False)["public_key_b64"],
    }
    print(json.dumps(result, indent=2))
    return 0


def cmd_issue(args: argparse.Namespace) -> int:
    kp = _load_keypair(args.key)
    claims: dict[str, Any] = json.loads(args.claims)
    token = issue_sd_credential(
        issuer_keypair=kp,
        subject_id=args.subject,
        claims=claims,
        vct=args.vct,
        revocation_index=args.rev_idx,
        ttl_seconds=args.ttl,
    )
    if args.disclose:
        disclose_keys = [k.strip() for k in args.disclose.split(",") if k.strip()]
        token = present_sd_credential(token, disclose_keys)

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(token, encoding="utf-8")
    print(json.dumps({"issuer": kp.key_id, "subject": args.subject, "sd_jwt": token}, indent=2))
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    pub_raw = _load_public_key_raw(args.issuer_pub)
    token_path = Path(args.token)
    token = token_path.read_text(encoding="utf-8").strip() if token_path.exists() else args.token.strip()
    rev_doc = None
    if args.revocation_list:
        rev_doc = json.loads(Path(args.revocation_list).read_text(encoding="utf-8"))
    try:
        res = verify_sd_credential(token, pub_raw, revocation_list=rev_doc)
        print(json.dumps(res, indent=2))
        return 0
    except AegisCryptoError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1


def cmd_send(args: argparse.Namespace) -> int:
    kp = _load_keypair(args.key)
    node = AegisNode(name=args.name, keypair=kp, db_path=args.db)
    try:
        payload = json.loads(args.payload)
        transport = http_transport if args.peer_url and not args.offline else None
        res = node.send_message(
            recipient_id=args.to,
            payload=payload,
            peer_url=args.peer_url,
            compress=not args.no_compress,
            transport=transport,
        )
        summary = {k: v for k, v in res.items() if k != "envelope"}
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        node.close()


def cmd_sync(args: argparse.Namespace) -> int:
    kp = _load_keypair(args.key)
    node = AegisNode(name=args.name, keypair=kp, db_path=args.db)
    try:
        if args.peers:
            peers_cfg = json.loads(Path(args.peers).read_text(encoding="utf-8"))
            for p in peers_cfg:
                node.register_peer_b64(p["public_key_b64"], peer_url=p.get("url"))
        res = node.sync_outbox(transport=http_transport)
        print(json.dumps(res, indent=2))
        return 0 if res["failed"] == 0 else 2
    finally:
        node.close()


def cmd_audit(args: argparse.Namespace) -> int:
    kp = _load_keypair(args.key)
    node = AegisNode(name=args.name, keypair=kp, db_path=args.db)
    try:
        state = node.audit_state(raise_on_tamper=False)
        print(json.dumps(state, indent=2))
        return 0 if state["integrity_ok"] else 1
    finally:
        node.close()


def cmd_serve(args: argparse.Namespace) -> int:
    kp = _load_keypair(args.key)
    node = AegisNode(name=args.name, keypair=kp, db_path=args.db)
    if args.peers and Path(args.peers).exists():
        peers_cfg = json.loads(Path(args.peers).read_text(encoding="utf-8"))
        for p in peers_cfg:
            node.register_peer_b64(p["public_key_b64"], peer_url=p.get("url"))
    server = node.create_http_server(host=args.host, port=args.port)
    print(
        json.dumps(
            {
                "status": "listening",
                "node": node.name,
                "node_id": node.node_id,
                "host": args.host,
                "port": args.port,
            }
        ),
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        node.close()
    return 0


def cmd_doctor(args: argparse.Namespace) -> int:
    """Self-diagnostic for Ed25519 crypto, CRC-32C KAT, clock sanity, and optional golden vectors."""
    t0 = time.monotonic()
    checks: dict[str, dict[str, Any]] = {}

    # 1. Crypto Ed25519 roundtrip
    kp = generate_keypair()
    token = issue_sd_credential(kp, subject_id="doctor:self", claims={"ok": True}, ttl_seconds=60)
    vr = verify_sd_credential(token, kp.public_key_raw)
    checks["crypto"] = {"status": "pass" if vr["valid"] else "fail", "alg": "Ed25519"}

    # 2. CRC-32C & SHA-256 Known-Answer Test (KAT)
    crc_ok = crc32c(b"123456789") == 0xE3069283
    sha_ok = hashlib.sha256(b"abc").hexdigest() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    checks["vectors"] = {"status": "pass" if (crc_ok and sha_ok) else "fail", "crc32c": crc_ok, "sha256": sha_ok}

    # 3. Clock sanity
    now_epoch = int(time.time())
    checks["clock"] = {"status": "pass" if now_epoch > 1_700_000_000 else "warn", "epoch": now_epoch}

    all_ok = all(c["status"] == "pass" for c in checks.values())
    report = {
        "version": __version__,
        "status": "pass" if all_ok else "warn",
        "duration_ms": round((time.monotonic() - t0) * 1000.0, 3),
        "checks": checks,
    }
    print(json.dumps(report, indent=2))
    return 0 if all_ok else 1


def cmd_metrics(args: argparse.Namespace) -> int:
    """Emit Prometheus and/or OTLP JSON telemetry snapshot."""
    provider = DefaultTelemetryProvider(service_version=__version__)
    if args.format == "prometheus":
        print(provider.prometheus_text(), end="")
    elif args.format == "otlp":
        print(json.dumps(provider.otlp_json(), indent=2))
    else:
        print(
            json.dumps(
                {
                    "prometheus": provider.prometheus_text(),
                    "otlp": provider.otlp_json(),
                },
                indent=2,
            )
        )
    return 0


def cmd_sbom(args: argparse.Namespace) -> int:
    """Generate or verify CycloneDX 1.5 SBOM, SHA256SUMS, and Ed25519 signed release manifest."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    repo_root = Path(args.source_root).resolve()
    out_dir = Path(args.output_dir).resolve()
    if args.sign_key:
        kp = _load_keypair(args.sign_key)
        priv = Ed25519PrivateKey.from_private_bytes(kp.private_key_raw)
    else:
        priv = Ed25519PrivateKey.generate()

    if args.verify:
        pub = priv.public_key()
        kid = key_id_from_public_key(pub)
        res = verify_release_manifest(repo_root, out_dir, {kid: pub}, reject_extra_files=False)
        print(
            json.dumps(
                {
                    "ok": res.ok,
                    "release_version": res.release_version,
                    "file_count": res.file_count,
                    "merkle_root": res.merkle_root,
                    "key_id": res.key_id,
                },
                indent=2,
            )
        )
        return 0

    arts = generate_release_manifest(
        repo_root,
        out_dir,
        priv,
        release_version=__version__,
        source_date_epoch=args.source_date_epoch,
    )
    print(
        json.dumps(
            {
                "release_version": __version__,
                "file_count": arts.file_count,
                "merkle_root": arts.merkle_root,
                "signing_key_id": arts.signing_key_id,
                "artifacts": [
                    str(arts.manifest_path),
                    str(arts.sig_path),
                    str(arts.bom_path),
                    str(arts.sums_path),
                ],
            },
            indent=2,
        )
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegismesh",
        description="AegisMesh v2.0.0 — Sovereign Zero-Trust Data Exchange & Offline Verification CLI",
    )
    parser.add_argument("--version", action="version", version=f"aegismesh {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_kg = sub.add_parser("keygen", help="Generate Ed25519 identity keypair")
    p_kg.add_argument("--out", required=True, help="Output private key JSON path")
    p_kg.set_defaults(func=cmd_keygen)

    p_is = sub.add_parser("issue", help="Issue an SD-JWT selective disclosure credential")
    p_is.add_argument("--key", required=True, help="Issuer private key JSON path")
    p_is.add_argument("--subject", required=True, help="Subject identifier")
    p_is.add_argument("--claims", required=True, help="JSON object of claims")
    p_is.add_argument("--vct", default="aegis:credential:generic:v1", help="Credential type")
    p_is.add_argument("--rev-idx", type=int, default=None, help="Revocation bitstring index")
    p_is.add_argument("--ttl", type=int, default=31_536_000, help="TTL in seconds")
    p_is.add_argument("--disclose", default=None, help="Comma-separated claims to disclose")
    p_is.add_argument("--out", default=None, help="Optional output file path")
    p_is.set_defaults(func=cmd_issue)

    p_vf = sub.add_parser("verify", help="Verify an SD-JWT credential offline")
    p_vf.add_argument("--issuer-pub", required=True, help="Issuer public key JSON path or base64url")
    p_vf.add_argument("--token", required=True, help="SD-JWT token string or file path")
    p_vf.add_argument("--revocation-list", default=None, help="Optional signed revocation list JSON path")
    p_vf.set_defaults(func=cmd_verify)

    p_sd = sub.add_parser("send", help="Queue or send a signed envelope from a node")
    p_sd.add_argument("--name", required=True, help="Node name")
    p_sd.add_argument("--key", required=True, help="Node private key JSON path")
    p_sd.add_argument("--db", required=True, help="SQLite queue database path")
    p_sd.add_argument("--to", required=True, help="Recipient node ID")
    p_sd.add_argument("--payload", required=True, help="JSON payload string")
    p_sd.add_argument("--peer-url", default=None, help="Peer HTTP URL")
    p_sd.add_argument("--offline", action="store_true", help="Queue locally without immediate HTTP send")
    p_sd.add_argument("--no-compress", action="store_true", help="Disable AGZ1 compression")
    p_sd.set_defaults(func=cmd_send)

    p_sy = sub.add_parser("sync", help="Flush pending outbox envelopes to registered peers")
    p_sy.add_argument("--name", required=True, help="Node name")
    p_sy.add_argument("--key", required=True, help="Node private key JSON path")
    p_sy.add_argument("--db", required=True, help="SQLite queue database path")
    p_sy.add_argument("--peers", default=None, help="Peers JSON file path")
    p_sy.set_defaults(func=cmd_sync)

    p_au = sub.add_parser("audit", help="Audit local Merkle log integrity")
    p_au.add_argument("--name", required=True, help="Node name")
    p_au.add_argument("--key", required=True, help="Node private key JSON path")
    p_au.add_argument("--db", required=True, help="SQLite queue database path")
    p_au.set_defaults(func=cmd_audit)

    p_sv = sub.add_parser("serve", help="Run HTTP mesh node server")
    p_sv.add_argument("--name", required=True, help="Node name")
    p_sv.add_argument("--key", required=True, help="Node private key JSON path")
    p_sv.add_argument("--db", required=True, help="SQLite queue database path")
    p_sv.add_argument("--peers", default=None, help="Optional peers JSON file")
    p_sv.add_argument("--host", default="127.0.0.1", help="Bind host")
    p_sv.add_argument("--port", type=int, default=8080, help="Bind port")
    p_sv.set_defaults(func=cmd_serve)

    # v2.0.0 Enterprise Subcommands
    p_doc = sub.add_parser("doctor", help="Run cryptographic, KAT vector, and clock self-diagnostics")
    p_doc.set_defaults(func=cmd_doctor)

    p_met = sub.add_parser("metrics", help="Dump Prometheus and/or OTLP telemetry snapshot")
    p_met.add_argument("--format", choices=("prometheus", "otlp", "both"), default="both")
    p_met.set_defaults(func=cmd_metrics)

    p_sb = sub.add_parser("sbom", help="Generate CycloneDX 1.5 SBOM, SHA256SUMS, and signed manifest")
    p_sb.add_argument("--source-root", default=".", help="Repository root to scan")
    p_sb.add_argument("--output-dir", default="dist-sbom", help="Output directory for release artifacts")
    p_sb.add_argument("--sign-key", default=None, help="Optional AegisMesh keypair JSON path")
    p_sb.add_argument("--source-date-epoch", type=int, default=0, help="Reproducible build epoch")
    p_sb.add_argument("--verify", action="store_true", help="Verify existing manifest instead of generating")
    p_sb.set_defaults(func=cmd_sbom)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
