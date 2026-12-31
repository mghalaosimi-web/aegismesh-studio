"""CycloneDX 1.5 SBOM, SHA256SUMS & Ed25519 Signed Release Manifest (v2.0.0)."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SIGNING_DOMAIN = b"AEGISMESH-RELEASE-MANIFEST-V2\x00"
NAMESPACE_AEGISMESH = uuid.UUID("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
_SHA256SUM_LINE_RE = re.compile(r"^([0-9a-f]{64})  ([^\x00\r\n]+)$")
_EXCLUDED_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".mypy_cache", "dist", "build", ".venv"})
_EXCLUDED_FILES = frozenset({"RELEASE_MANIFEST.json", "RELEASE_MANIFEST.sig", "bom.cdx.json", "SHA256SUMS"})
_INCLUDED_SUFFIXES = frozenset({".py", ".toml", ".cfg", ".json", ".yaml", ".yml", ".md", ".mjs", ".html", ".txt"})


class ManifestError(Exception):
    """Base error for AegisMesh release manifest & SBOM verification."""


class ManifestFormatError(ManifestError):
    """Non-canonical JSON, duplicate keys, or invalid schema."""


class PathSafetyError(ManifestError):
    """Symlink, path traversal, or non-regular file detected."""


class UntrustedKeyError(ManifestError):
    """Signing key ID is not in the trusted key map."""


class SignatureVerificationError(ManifestError):
    """Detached Ed25519 signature over manifest artifacts failed."""


class ArtifactBindingError(ManifestError):
    """Mismatch between RELEASE_MANIFEST.json, bom.cdx.json, and SHA256SUMS."""


class DigestMismatchError(ManifestError):
    """File SHA-256 digest or byte size does not match manifest."""


class MissingFileError(ManifestError):
    """Manifested file is missing from the repository."""


class ExtraFileError(ManifestError):
    """Unmanifested file found in repository when reject_extra_files=True."""


@dataclass(frozen=True, slots=True)
class FileEntry:
    path: str
    category: str
    size_bytes: int
    sha256: str


@dataclass(frozen=True, slots=True)
class ReleaseArtifacts:
    manifest_path: Path
    sig_path: Path
    bom_path: Path
    sums_path: Path
    merkle_root: str
    file_count: int
    signing_key_id: str


@dataclass(frozen=True, slots=True)
class VerificationResult:
    ok: bool
    key_id: str
    file_count: int
    merkle_root: str
    release_version: str


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ManifestFormatError(f"Duplicate JSON key detected: {k}")
        out[k] = v
    return out


def _validate_rel_posix_path(rel: str) -> None:
    if not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel:
        raise PathSafetyError(f"Unsafe manifest path: {rel!r}")
    if ".." in rel.split("/"):
        raise PathSafetyError(f"Path traversal segment in manifest path: {rel!r}")


def _categorize_file(rel: str) -> str:
    if rel.startswith("tests/"):
        return "test"
    if rel.startswith("docs/") or rel.endswith((".md", ".json", ".yaml", ".yml")):
        return "spec"
    return "source"


def _hash_file_streaming(path: Path) -> tuple[int, str]:
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            size += len(chunk)
            h.update(chunk)
    return size, h.hexdigest()


def scan_repository(repo_root: Path) -> list[FileEntry]:
    """Deterministically scan repository files, rejecting symlinks and path escapes."""
    root = repo_root.resolve()
    entries: list[FileEntry] = []
    for item in root.rglob("*"):
        rel_parts = item.relative_to(root).parts
        if any(part in _EXCLUDED_DIRS for part in rel_parts):
            continue
        if item.name in _EXCLUDED_FILES:
            continue
        if item.is_symlink():
            raise PathSafetyError(f"Symlink rejected in release scan: {item}")
        if not item.is_file():
            continue
        if item.suffix.lower() not in _INCLUDED_SUFFIXES and item.name not in {"Dockerfile", "LICENSE"}:
            continue
        resolved = item.resolve()
        if not resolved.is_relative_to(root):
            raise PathSafetyError(f"Path escapes repository root: {item}")
        rel = item.relative_to(root).as_posix()
        _validate_rel_posix_path(rel)
        size, digest = _hash_file_streaming(item)
        entries.append(FileEntry(path=rel, category=_categorize_file(rel), size_bytes=size, sha256=digest))

    entries.sort(key=lambda e: e.path.encode("utf-8"))
    return entries


def compute_merkle_root(entries: Sequence[FileEntry]) -> str:
    """Domain-separated binary SHA-256 Merkle root over sorted file entries."""
    if not entries:
        return hashlib.sha256(b"").hexdigest()
    level = [
        hashlib.sha256(b"\x00" + e.path.encode("utf-8") + b"\x00" + bytes.fromhex(e.sha256)).digest()
        for e in entries
    ]
    while len(level) > 1:
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            next_level.append(hashlib.sha256(b"\x01" + left + right).digest())
        level = next_level
    return level[0].hex()


def build_sha256sums(entries: Sequence[FileEntry]) -> bytes:
    lines = [f"{e.sha256}  {e.path}\n" for e in entries]
    return "".join(lines).encode("utf-8")


def build_cyclonedx_15(
    entries: Sequence[FileEntry],
    *,
    version: str,
    source_date_epoch: int = 0,
) -> dict[str, Any]:
    """Build deterministic CycloneDX 1.5 SBOM JSON matching the 1.5 object tools schema."""
    merkle_root = compute_merkle_root(entries)
    serial = f"urn:uuid:{uuid.uuid5(NAMESPACE_AEGISMESH, merkle_root)}"
    ts = datetime.fromtimestamp(source_date_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    components = [
        {
            "bom-ref": f"file:{e.path}",
            "type": "file",
            "name": e.path,
            "version": version,
            "hashes": [{"alg": "SHA-256", "content": e.sha256}],
            "properties": [
                {"name": "aegismesh:category", "value": e.category},
                {"name": "aegismesh:size_bytes", "value": str(e.size_bytes)},
            ],
        }
        for e in entries
    ]
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": ts,
            "lifecycles": [{"phase": "post-build"}],
            "tools": {
                "components": [
                    {"type": "application", "name": "aegismesh-sbom-generator", "version": version}
                ]
            },
            "component": {
                "bom-ref": f"pkg:pypi/aegismesh@{version}",
                "type": "application",
                "name": "aegismesh",
                "version": version,
            },
        },
        "components": components,
    }


def build_signing_payload(manifest_bytes: bytes, bom_bytes: bytes, sums_bytes: bytes) -> bytes:
    return (
        SIGNING_DOMAIN
        + hashlib.sha256(manifest_bytes).digest()
        + hashlib.sha256(bom_bytes).digest()
        + hashlib.sha256(sums_bytes).digest()
    )


def key_id_from_public_key(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()


def generate_release_manifest(
    repo_root: Path,
    out_dir: Path,
    signing_key: Ed25519PrivateKey,
    *,
    release_version: str = "2.0.0",
    source_date_epoch: int = 0,
) -> ReleaseArtifacts:
    """Generate deterministic bom.cdx.json, SHA256SUMS, RELEASE_MANIFEST.json, and Ed25519 .sig."""
    out_dir.mkdir(parents=True, exist_ok=True)
    entries = scan_repository(repo_root)
    if not entries:
        raise ManifestFormatError("No files found to include in release manifest")
    merkle_root = compute_merkle_root(entries)
    sums_bytes = build_sha256sums(entries)
    bom_dict = build_cyclonedx_15(entries, version=release_version, source_date_epoch=source_date_epoch)
    bom_bytes = _canonical_json(bom_dict)
    kid = key_id_from_public_key(signing_key.public_key())

    manifest_dict = {
        "schema_version": "aegismesh.release-manifest/2.0",
        "project": "aegismesh",
        "release_version": release_version,
        "source_date_epoch": source_date_epoch,
        "hash_algorithm": "SHA-256",
        "signature_algorithm": "Ed25519",
        "signing_key_id": kid,
        "file_count": len(entries),
        "merkle_root_sha256": merkle_root,
        "artifacts": {
            "bom.cdx.json": {"size_bytes": len(bom_bytes), "sha256": hashlib.sha256(bom_bytes).hexdigest()},
            "SHA256SUMS": {"size_bytes": len(sums_bytes), "sha256": hashlib.sha256(sums_bytes).hexdigest()},
        },
        "files": [
            {"path": e.path, "category": e.category, "size_bytes": e.size_bytes, "sha256": e.sha256}
            for e in entries
        ],
    }
    manifest_bytes = _canonical_json(manifest_dict)
    sig_bytes = signing_key.sign(build_signing_payload(manifest_bytes, bom_bytes, sums_bytes))

    manifest_path = out_dir / "RELEASE_MANIFEST.json"
    sig_path = out_dir / "RELEASE_MANIFEST.sig"
    bom_path = out_dir / "bom.cdx.json"
    sums_path = out_dir / "SHA256SUMS"

    manifest_path.write_bytes(manifest_bytes)
    sig_path.write_bytes(sig_bytes)
    bom_path.write_bytes(bom_bytes)
    sums_path.write_bytes(sums_bytes)

    return ReleaseArtifacts(
        manifest_path=manifest_path,
        sig_path=sig_path,
        bom_path=bom_path,
        sums_path=sums_path,
        merkle_root=merkle_root,
        file_count=len(entries),
        signing_key_id=kid,
    )


def verify_release_manifest(
    repo_root: Path,
    release_dir: Path,
    trusted_keys: Mapping[str, Ed25519PublicKey],
    *,
    reject_extra_files: bool = True,
) -> VerificationResult:
    """Fail-closed offline verification of RELEASE_MANIFEST.json, bom.cdx.json, SHA256SUMS & filesystem."""
    manifest_path = release_dir / "RELEASE_MANIFEST.json"
    sig_path = release_dir / "RELEASE_MANIFEST.sig"
    bom_path = release_dir / "bom.cdx.json"
    sums_path = release_dir / "SHA256SUMS"

    for p in (manifest_path, sig_path, bom_path, sums_path):
        if p.is_symlink() or not p.is_file():
            raise PathSafetyError(f"Missing or unsafe release artifact: {p.name}")

    manifest_bytes = manifest_path.read_bytes()
    sig_bytes = sig_path.read_bytes()
    bom_bytes = bom_path.read_bytes()
    sums_bytes = sums_path.read_bytes()

    if len(sig_bytes) != 64:
        raise SignatureVerificationError(f"Invalid Ed25519 signature length: {len(sig_bytes)}")

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"), object_pairs_hook=_no_duplicate_keys_hook)
    except ManifestFormatError:
        raise
    except Exception as exc:
        raise ManifestFormatError(f"Invalid JSON in RELEASE_MANIFEST.json: {exc}") from exc

    if not hmac.compare_digest(_canonical_json(manifest), manifest_bytes):
        raise ManifestFormatError("RELEASE_MANIFEST.json is not in canonical JSON form")

    if manifest.get("schema_version") != "aegismesh.release-manifest/2.0":
        raise ManifestFormatError("Unsupported manifest schema_version")
    if manifest.get("signature_algorithm") != "Ed25519":
        raise ManifestFormatError("Unsupported signature_algorithm")

    kid = str(manifest.get("signing_key_id", ""))
    pub = trusted_keys.get(kid)
    if pub is None:
        raise UntrustedKeyError(f"Untrusted signing_key_id: {kid}")
    if not hmac.compare_digest(key_id_from_public_key(pub), kid):
        raise UntrustedKeyError("Public key digest does not match signing_key_id")

    payload = build_signing_payload(manifest_bytes, bom_bytes, sums_bytes)
    try:
        pub.verify(sig_bytes, payload)
    except InvalidSignature as exc:
        raise SignatureVerificationError("Detached Ed25519 signature verification failed") from exc

    # Cross-artifact binding
    arts = manifest.get("artifacts", {})
    for name, raw in (("bom.cdx.json", bom_bytes), ("SHA256SUMS", sums_bytes)):
        ref = arts.get(name, {})
        if ref.get("size_bytes") != len(raw) or not hmac.compare_digest(
            str(ref.get("sha256", "")), hashlib.sha256(raw).hexdigest()
        ):
            raise ArtifactBindingError(f"Artifact digest mismatch for {name}")

    # Parse SHA256SUMS strictly
    sums_map: dict[str, str] = {}
    for line in sums_bytes.decode("utf-8").splitlines():
        m = _SHA256SUM_LINE_RE.match(line)
        if not m:
            raise ManifestFormatError(f"Malformed SHA256SUMS line: {line!r}")
        digest, rel = m.group(1), m.group(2)
        _validate_rel_posix_path(rel)
        if rel in sums_map:
            raise ManifestFormatError(f"Duplicate path in SHA256SUMS: {rel}")
        sums_map[rel] = digest

    # Parse CycloneDX 1.5
    bom = json.loads(bom_bytes.decode("utf-8"), object_pairs_hook=_no_duplicate_keys_hook)
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5":
        raise ArtifactBindingError("Invalid CycloneDX 1.5 header")
    if not isinstance(bom.get("metadata", {}).get("tools"), dict):
        raise ArtifactBindingError("CycloneDX 1.5 metadata.tools must be an object")
    bom_map = {c["name"]: c["hashes"][0]["content"] for c in bom.get("components", [])}

    # 1:1 parity across manifest, SHA256SUMS, bom.cdx.json
    manifest_entries: list[FileEntry] = []
    manifest_map: dict[str, FileEntry] = {}
    for item in manifest.get("files", []):
        rel = item["path"]
        _validate_rel_posix_path(rel)
        fe = FileEntry(rel, item["category"], int(item["size_bytes"]), item["sha256"])
        manifest_entries.append(fe)
        manifest_map[rel] = fe

    if set(manifest_map.keys()) != set(sums_map.keys()) or set(manifest_map.keys()) != set(bom_map.keys()):
        raise ArtifactBindingError("File set mismatch across manifest, SHA256SUMS, and bom.cdx.json")

    for rel, fe in manifest_map.items():
        if not hmac.compare_digest(fe.sha256, sums_map[rel]) or not hmac.compare_digest(fe.sha256, bom_map[rel]):
            raise ArtifactBindingError(f"Digest parity mismatch across artifacts for {rel}")

    if not hmac.compare_digest(compute_merkle_root(manifest_entries), str(manifest["merkle_root_sha256"])):
        raise ArtifactBindingError("Merkle root mismatch in RELEASE_MANIFEST.json")

    # Filesystem scan & verification
    actual_entries = scan_repository(repo_root)
    actual_map = {e.path: e for e in actual_entries}
    for rel, expected in manifest_map.items():
        actual = actual_map.get(rel)
        if actual is None:
            raise MissingFileError(f"Manifested file missing: {rel}")
        if actual.size_bytes != expected.size_bytes or not hmac.compare_digest(actual.sha256, expected.sha256):
            raise DigestMismatchError(f"File tampered or size mismatch: {rel}")

    if reject_extra_files:
        extras = set(actual_map.keys()) - set(manifest_map.keys())
        if extras:
            raise ExtraFileError(f"Unmanifested files found: {sorted(extras)[:5]}")

    return VerificationResult(
        ok=True,
        key_id=kid,
        file_count=len(manifest_entries),
        merkle_root=str(manifest["merkle_root_sha256"]),
        release_version=str(manifest["release_version"]),
    )
