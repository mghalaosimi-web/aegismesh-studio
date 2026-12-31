"""W3C Bitstring Status List v1.0 & eIDAS 2.0 ARF Bidirectional Bridge (v2.0.0)."""

from __future__ import annotations

import base64
import gzip
import io
import json
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any, Literal, Mapping

from aegismesh.core.signer_hsm import SignerProvider

W3C_CREDENTIALS_V2_CONTEXT = "https://www.w3.org/ns/credentials/v2"
DEFAULT_MIN_ENTRIES = 131_072  # W3C Bitstring Status List v1.0 minimum group-privacy floor (16 KiB @ 1-bit)
MAX_DECOMPRESSED_BYTES = 4 * 1024 * 1024  # 4 MiB zip-bomb defense cap
ALLOWED_STATUS_SIZES = (1, 2)


class StatusListError(ValueError):
    """Base exception for W3C Bitstring Status List errors."""


class StatusListZipBombError(StatusListError):
    """Decompressed GZIP bitstring exceeded safe memory ceiling."""


class StatusPurposeMismatchError(StatusListError):
    """Status purpose mismatch or eIDAS 2.0 mdoc suspension violation."""


class StatusIndexOutOfRangeError(StatusListError):
    """Credential statusListIndex is negative or outside bitstring bounds."""


class StatusPurpose(str, Enum):
    REVOCATION = "revocation"
    SUSPENSION = "suspension"
    REFRESH = "refresh"
    MESSAGE = "message"


class StatusCode2Bit(IntEnum):
    VALID = 0x0
    REVOKED = 0x1
    SUSPENDED = 0x2
    RESERVED = 0x3


@dataclass(frozen=True, slots=True)
class StatusMessageEntry:
    status: str  # "0x0", "0x1", ...
    message: str


DEFAULT_2BIT_MESSAGES: tuple[StatusMessageEntry, ...] = (
    StatusMessageEntry("0x0", "VALID"),
    StatusMessageEntry("0x1", "REVOKED"),
    StatusMessageEntry("0x2", "SUSPENDED"),
    StatusMessageEntry("0x3", "RESERVED"),
)


@dataclass(frozen=True, slots=True)
class RevocationCheckpoint:
    checkpoint_id: str
    issuer: str
    status_purpose: StatusPurpose
    status_size: Literal[1, 2]
    total_entries: int
    bitstring_raw: bytes
    issued_at: datetime
    valid_until: datetime | None = None
    ttl_seconds: int = 300
    eidas_credential_profile: Literal["vc-jsonld", "sd-jwt-vc", "mdoc-revocation-only"] = "vc-jsonld"


def encode_bitstring_multibase(raw_bitstring: bytes, *, mtime: int = 0) -> str:
    """Deterministic RFC 1952 GZIP + multibase 'u' unpadded base64url encoding."""
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=9, mtime=mtime) as gz:
        gz.write(raw_bitstring)
    compressed = buf.getvalue()
    b64u = base64.urlsafe_b64encode(compressed).rstrip(b"=").decode("ascii")
    return "u" + b64u


def decode_bitstring_multibase(
    encoded_list: str,
    *,
    max_decompressed_bytes: int = MAX_DECOMPRESSED_BYTES,
) -> bytes:
    """Strictly validate multibase 'u', unpadded base64url, and bounded streaming GZIP decompression."""
    if not isinstance(encoded_list, str) or not encoded_list.startswith("u"):
        raise StatusListError("encodedList must start with multibase 'u' prefix")
    body = encoded_list[1:]
    if not body or "=" in body or any(ch.isspace() for ch in body):
        raise StatusListError("encodedList must be unpadded base64url without whitespace")
    pad = "=" * ((4 - len(body) % 4) % 4)
    try:
        compressed = base64.urlsafe_b64decode(body + pad)
    except Exception as exc:
        raise StatusListError("Invalid base64url in encodedList") from exc

    decomp = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    chunks: list[bytes] = []
    total = 0
    step = 4096
    try:
        for pos in range(0, len(compressed), step):
            out = decomp.decompress(compressed[pos : pos + step], max_decompressed_bytes - total + 1)
            total += len(out)
            if total > max_decompressed_bytes:
                raise StatusListZipBombError(
                    f"Decompressed bitstring exceeds {max_decompressed_bytes} bytes limit"
                )
            chunks.append(out)
            while decomp.unconsumed_tail:
                out = decomp.decompress(decomp.unconsumed_tail, max_decompressed_bytes - total + 1)
                total += len(out)
                if total > max_decompressed_bytes:
                    raise StatusListZipBombError(
                        f"Decompressed bitstring exceeds {max_decompressed_bytes} bytes limit"
                    )
                chunks.append(out)
        tail = decomp.flush(max_decompressed_bytes - total + 1)
        total += len(tail)
        if total > max_decompressed_bytes:
            raise StatusListZipBombError(
                f"Decompressed bitstring exceeds {max_decompressed_bytes} bytes limit"
            )
        chunks.append(tail)
    except StatusListZipBombError:
        raise
    except zlib.error as exc:
        raise StatusListError(f"Corrupted GZIP bitstring: {exc}") from exc
    return b"".join(chunks)


def set_status_bit(
    buf: bytearray,
    index: int,
    value: int,
    status_size: Literal[1, 2] = 1,
) -> None:
    """MSB-first W3C Bitstring Status List packing."""
    if status_size not in ALLOWED_STATUS_SIZES:
        raise StatusListError(f"Unsupported statusSize: {status_size}")
    max_val = (1 << status_size) - 1
    if value < 0 or value > max_val:
        raise StatusListError(f"Status value {value} out of range 0..{max_val}")
    total_entries = (len(buf) * 8) // status_size
    if index < 0 or index >= total_entries:
        raise StatusIndexOutOfRangeError(f"Index {index} out of bounds [0, {total_entries})")
    bit_offset = index * status_size
    byte_idx = bit_offset // 8
    shift = 8 - status_size - (bit_offset % 8)
    mask = max_val << shift
    buf[byte_idx] = (buf[byte_idx] & ~mask) | ((value & max_val) << shift)


def get_status_bit(
    buf: bytes,
    index: int,
    status_size: Literal[1, 2] = 1,
) -> int:
    """MSB-first W3C Bitstring Status List lookup."""
    if status_size not in ALLOWED_STATUS_SIZES:
        raise StatusListError(f"Unsupported statusSize: {status_size}")
    total_entries = (len(buf) * 8) // status_size
    if index < 0 or index >= total_entries:
        raise StatusIndexOutOfRangeError(f"Index {index} out of bounds [0, {total_entries})")
    bit_offset = index * status_size
    byte_idx = bit_offset // 8
    shift = 8 - status_size - (bit_offset % 8)
    mask = (1 << status_size) - 1
    return (buf[byte_idx] >> shift) & mask


def checkpoint_to_w3c_credential(
    checkpoint: RevocationCheckpoint,
    *,
    credential_id: str,
    status_messages: tuple[StatusMessageEntry, ...] | None = None,
    signer: SignerProvider | None = None,
    enforce_min_length: bool = True,
) -> dict[str, Any]:
    """Convert AegisMesh RevocationCheckpoint to W3C BitstringStatusListCredential JSON-LD."""
    if checkpoint.status_size not in ALLOWED_STATUS_SIZES:
        raise StatusListError(f"Unsupported statusSize: {checkpoint.status_size}")
    if (
        checkpoint.eidas_credential_profile == "mdoc-revocation-only"
        and checkpoint.status_purpose == StatusPurpose.SUSPENSION
    ):
        raise StatusPurposeMismatchError(
            "eIDAS 2.0 ARF mdoc-revocation-only profile forbids suspension statusPurpose"
        )
    min_bytes = (DEFAULT_MIN_ENTRIES * checkpoint.status_size) // 8
    raw = checkpoint.bitstring_raw
    if enforce_min_length and len(raw) < min_bytes:
        raise StatusListError(
            f"Bitstring length {len(raw)}B below W3C minimum {min_bytes}B ({DEFAULT_MIN_ENTRIES} entries)"
        )

    subject: dict[str, Any] = {
        "id": f"{credential_id}#list",
        "type": "BitstringStatusList",
        "statusPurpose": checkpoint.status_purpose.value,
        "encodedList": encode_bitstring_multibase(raw, mtime=0),
        "ttl": checkpoint.ttl_seconds,
    }
    if checkpoint.status_size > 1:
        msgs = status_messages or DEFAULT_2BIT_MESSAGES
        expected_len = 1 << checkpoint.status_size
        if len(msgs) != expected_len:
            raise StatusListError(f"statusSize={checkpoint.status_size} requires {expected_len} statusMessages")
        subject["statusSize"] = checkpoint.status_size
        subject["statusMessages"] = [{"status": m.status, "message": m.message} for m in msgs]

    cred: dict[str, Any] = {
        "@context": [W3C_CREDENTIALS_V2_CONTEXT],
        "id": credential_id,
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "issuer": checkpoint.issuer,
        "validFrom": checkpoint.issued_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "credentialSubject": subject,
    }
    if checkpoint.valid_until is not None:
        cred["validUntil"] = checkpoint.valid_until.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if signer is not None:
        canonical = json.dumps(cred, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = signer.sign(b"AEGIS-W3C-BSL-V1\x00" + canonical)
        cred["proof"] = {
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": signer.key_metadata.kid,
            "proofPurpose": "assertionMethod",
            "proofValue": "u" + base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii"),
        }
    return cred


def verify_w3c_credential_proof(payload: Mapping[str, Any], signer: SignerProvider) -> bool:
    """Verify detached DataIntegrityProof attached by checkpoint_to_w3c_credential."""
    proof = payload.get("proof")
    if not isinstance(proof, Mapping) or "proofValue" not in proof:
        return False
    pv = str(proof["proofValue"])
    if not pv.startswith("u"):
        return False
    body = pv[1:]
    pad = "=" * ((4 - len(body) % 4) % 4)
    try:
        sig = base64.urlsafe_b64decode(body + pad)
    except Exception:
        return False
    unsigned = {k: v for k, v in payload.items() if k != "proof"}
    canonical = json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return signer.verify(b"AEGIS-W3C-BSL-V1\x00" + canonical, sig)


def w3c_credential_to_checkpoint(
    payload: Mapping[str, Any],
    *,
    checkpoint_id: str | None = None,
    max_decompressed_bytes: int = MAX_DECOMPRESSED_BYTES,
    enforce_min_length: bool = True,
    expected_purpose: StatusPurpose | None = None,
) -> RevocationCheckpoint:
    """Validate and decode a W3C BitstringStatusListCredential JSON-LD payload."""
    ctx = payload.get("@context", [])
    if W3C_CREDENTIALS_V2_CONTEXT not in ctx:
        raise StatusListError("Missing W3C VC v2 @context")
    types = payload.get("type", [])
    if "BitstringStatusListCredential" not in types:
        raise StatusListError("Missing BitstringStatusListCredential type")
    subj = payload.get("credentialSubject")
    if not isinstance(subj, Mapping) or subj.get("type") != "BitstringStatusList":
        raise StatusListError("Invalid credentialSubject for BitstringStatusList")

    try:
        purpose = StatusPurpose(subj["statusPurpose"])
    except (KeyError, ValueError) as exc:
        raise StatusListError(f"Invalid statusPurpose: {exc}") from exc
    if expected_purpose is not None and purpose != expected_purpose:
        raise StatusPurposeMismatchError(f"Expected {expected_purpose.value}, got {purpose.value}")

    status_size = int(subj.get("statusSize", 1))
    if status_size not in ALLOWED_STATUS_SIZES:
        raise StatusListError(f"Unsupported statusSize: {status_size}")
    if status_size > 1:
        msgs = subj.get("statusMessages")
        if not isinstance(msgs, list) or len(msgs) != (1 << status_size):
            raise StatusListError(f"statusSize={status_size} requires {1 << status_size} statusMessages")

    raw = decode_bitstring_multibase(
        str(subj.get("encodedList", "")),
        max_decompressed_bytes=max_decompressed_bytes,
    )
    total_entries = (len(raw) * 8) // status_size
    if enforce_min_length and total_entries < DEFAULT_MIN_ENTRIES:
        raise StatusListError(
            f"Decoded bitstring has {total_entries} entries (< W3C minimum {DEFAULT_MIN_ENTRIES})"
        )

    valid_from = datetime.fromisoformat(str(payload["validFrom"]).replace("Z", "+00:00"))
    valid_until_raw = payload.get("validUntil")
    valid_until = (
        datetime.fromisoformat(str(valid_until_raw).replace("Z", "+00:00"))
        if valid_until_raw
        else None
    )

    return RevocationCheckpoint(
        checkpoint_id=checkpoint_id or str(payload.get("id", "checkpoint:w3c")),
        issuer=str(payload["issuer"]),
        status_purpose=purpose,
        status_size=status_size,  # type: ignore[arg-type]
        total_entries=total_entries,
        bitstring_raw=raw,
        issued_at=valid_from,
        valid_until=valid_until,
        ttl_seconds=int(subj.get("ttl", 300)),
    )


def build_status_list_entry(
    *,
    status_list_credential_url: str,
    index: int,
    status_purpose: StatusPurpose,
    status_size: Literal[1, 2] = 1,
    entry_id: str | None = None,
) -> dict[str, Any]:
    if index < 0:
        raise StatusIndexOutOfRangeError("statusListIndex must be non-negative")
    entry: dict[str, Any] = {
        "id": entry_id or f"{status_list_credential_url}#{index}",
        "type": "BitstringStatusListEntry",
        "statusPurpose": status_purpose.value,
        "statusListIndex": str(index),
        "statusListCredential": status_list_credential_url,
    }
    if status_size > 1:
        entry["statusSize"] = status_size
    return entry


def to_eidas_arf_status_hint(checkpoint: RevocationCheckpoint) -> dict[str, Any]:
    """Return eIDAS 2.0 ARF interoperability metadata for EUDI Wallet bridges."""
    return {
        "profile": checkpoint.eidas_credential_profile,
        "status_purpose": checkpoint.status_purpose.value,
        "status_size_bits": checkpoint.status_size,
        "ttl_seconds": checkpoint.ttl_seconds,
        "total_entries": checkpoint.total_entries,
        "mdoc_suspension_allowed": False,
        "code_map": {
            "0x0": "VALID",
            "0x1": "REVOKED",
            "0x2": "SUSPENDED",
            "0x3": "RESERVED",
        },
    }
