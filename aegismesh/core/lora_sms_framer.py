"""Low-Bandwidth LoRaWAN / SMS MTU Framing Adapter with CRC-32C & SHA-256 (v2.0.0)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from collections import OrderedDict
from dataclasses import dataclass
from enum import IntEnum

FRAME_MAGIC: bytes = b"AF"
FRAME_VERSION: int = 2
HEADER_STRUCT = struct.Struct("!2sBB8sHHBB")
HEADER_SIZE: int = HEADER_STRUCT.size  # 18 bytes
TRAILER_SIZE: int = 4  # CRC-32C uint32
OVERHEAD_SIZE: int = HEADER_SIZE + TRAILER_SIZE  # 22 bytes
SHA256_SIZE: int = 32

FLAG_HAS_SHA256 = 0x01
FLAG_URGENT = 0x04


class TransportProfile(IntEnum):
    SMS_160_RAW = 0x01   # MTU=160B, max payload=138B
    SMS_160_B64 = 0x02   # MTU=160 ASCII chars -> 120B raw -> max payload=98B
    SMS_140_RAW = 0x03   # MTU=140B (GSM 03.40 8-bit) -> max payload=118B
    LORA_222_RAW = 0x04  # MTU=222B (LoRaWAN DR3+) -> max payload=200B


_PROFILE_RAW_LIMITS: dict[TransportProfile, int] = {
    TransportProfile.SMS_160_RAW: 160,
    TransportProfile.SMS_160_B64: 120,
    TransportProfile.SMS_140_RAW: 140,
    TransportProfile.LORA_222_RAW: 222,
}


class FrameError(ValueError):
    """Base framing error."""


class FrameCrcError(FrameError):
    """CRC-32C mismatch on fragment."""


class FrameMtuError(FrameError):
    """Fragment exceeds transport MTU budget."""


class FrameFormatError(FrameError):
    """Malformed frame header, version, or Base64 encoding."""


class ReassemblyIntegrityError(FrameError):
    """Reassembled logical payload failed SHA-256 verification."""


class ReassemblyConflictError(FrameError):
    """Conflicting fragment payload or metadata for same msg_id."""


class ReassemblyCapacityError(FrameError):
    """Reassembler in-flight message or byte cap exceeded."""


def _build_crc32c_table() -> tuple[int, ...]:
    poly = 0x82F63B78  # Castagnoli reflected
    table = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = (crc >> 1) ^ poly if (crc & 1) else (crc >> 1)
        table.append(crc)
    return tuple(table)


_CRC32C_TABLE = _build_crc32c_table()


def crc32c(data: bytes) -> int:
    """Compute Castagnoli CRC-32C (test vector: crc32c(b'123456789') == 0xE3069283)."""
    crc = 0xFFFFFFFF
    table = _CRC32C_TABLE
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def profile_max_payload(profile: TransportProfile) -> int:
    return _PROFILE_RAW_LIMITS[profile] - OVERHEAD_SIZE


@dataclass(frozen=True, slots=True)
class Frame:
    version: int
    flags: int
    profile: TransportProfile
    msg_id: bytes
    frag_idx: int
    frag_total: int
    payload: bytes
    crc32c: int


def encode_frame(frame: Frame, *, armor_base64: bool = False) -> bytes:
    max_pl = profile_max_payload(frame.profile)
    if len(frame.payload) > max_pl:
        raise FrameMtuError(f"Payload {len(frame.payload)}B exceeds profile max {max_pl}B")
    if len(frame.msg_id) != 8:
        raise FrameFormatError("msg_id must be exactly 8 bytes")
    if frame.frag_total < 1 or frame.frag_idx < 0 or frame.frag_idx >= frame.frag_total:
        raise FrameFormatError("Invalid frag_idx / frag_total bounds")
    ver_flags = ((frame.version & 0x0F) << 4) | (frame.flags & 0x0F)
    header = HEADER_STRUCT.pack(
        FRAME_MAGIC,
        ver_flags,
        int(frame.profile),
        frame.msg_id,
        frame.frag_idx,
        frame.frag_total,
        len(frame.payload),
        0,
    )
    body = header + frame.payload
    computed_crc = crc32c(body)
    wire = body + struct.pack("!I", computed_crc)
    if armor_base64 or frame.profile == TransportProfile.SMS_160_B64:
        return base64.b64encode(wire)
    return wire


def decode_frame(
    raw: bytes,
    *,
    expected_profile: TransportProfile | None = None,
) -> Frame:
    data = raw
    if not raw.startswith(FRAME_MAGIC):
        try:
            data = base64.b64decode(raw, validate=True)
        except Exception as exc:
            raise FrameFormatError("Invalid frame magic or malformed Base64 armor") from exc
    if len(data) < OVERHEAD_SIZE:
        raise FrameFormatError(f"Frame too short ({len(data)}B < {OVERHEAD_SIZE}B)")
    magic, ver_flags, prof_val, msg_id, frag_idx, frag_total, payload_len, reserved = HEADER_STRUCT.unpack_from(
        data, 0
    )
    if magic != FRAME_MAGIC:
        raise FrameFormatError("Invalid frame magic")
    version = (ver_flags >> 4) & 0x0F
    flags = ver_flags & 0x0F
    if version != FRAME_VERSION:
        raise FrameFormatError(f"Unsupported frame version: {version}")
    if reserved != 0:
        raise FrameFormatError("Non-zero reserved header byte")
    try:
        profile = TransportProfile(prof_val)
    except ValueError as exc:
        raise FrameFormatError(f"Unknown transport profile: {prof_val}") from exc
    if expected_profile is not None and profile != expected_profile:
        raise FrameFormatError(f"Profile mismatch: expected {expected_profile}, got {profile}")
    if len(data) != OVERHEAD_SIZE + payload_len:
        raise FrameFormatError(f"Frame length mismatch: expected {OVERHEAD_SIZE + payload_len}B, got {len(data)}B")
    if frag_total < 1 or frag_idx >= frag_total:
        raise FrameFormatError("Invalid fragment indices")
    max_pl = profile_max_payload(profile)
    if payload_len > max_pl:
        raise FrameMtuError(f"Payload {payload_len}B exceeds profile max {max_pl}B")

    expected_crc = struct.unpack_from("!I", data, HEADER_SIZE + payload_len)[0]
    actual_crc = crc32c(data[: HEADER_SIZE + payload_len])
    if actual_crc != expected_crc:
        raise FrameCrcError(f"CRC-32C mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}")

    return Frame(
        version=version,
        flags=flags,
        profile=profile,
        msg_id=msg_id,
        frag_idx=frag_idx,
        frag_total=frag_total,
        payload=data[HEADER_SIZE : HEADER_SIZE + payload_len],
        crc32c=actual_crc,
    )


def fragment_message(
    data: bytes,
    profile: TransportProfile,
    *,
    msg_id: bytes | None = None,
    include_sha256: bool = True,
    max_fragments: int = 256,
    flags: int = 0,
) -> list[bytes]:
    """Fragment logical payload (+ optional 32B SHA-256) into wire-ready MTU-compliant frames."""
    mid = msg_id if msg_id is not None else secrets.token_bytes(8)
    if len(mid) != 8:
        raise FrameFormatError("msg_id must be 8 bytes")
    effective_flags = flags | (FLAG_HAS_SHA256 if include_sha256 else 0)
    logical = data + (hashlib.sha256(data).digest() if include_sha256 else b"")
    max_pl = profile_max_payload(profile)
    slices = [logical[i : i + max_pl] for i in range(0, len(logical), max_pl)] or [b""]
    if len(slices) > max_fragments:
        raise FrameMtuError(f"Message requires {len(slices)} fragments (> max {max_fragments})")
    total = len(slices)
    frames: list[bytes] = []
    for idx, chunk in enumerate(slices):
        f = Frame(
            version=FRAME_VERSION,
            flags=effective_flags,
            profile=profile,
            msg_id=mid,
            frag_idx=idx,
            frag_total=total,
            payload=chunk,
            crc32c=0,
        )
        frames.append(encode_frame(f, armor_base64=(profile == TransportProfile.SMS_160_B64)))
    return frames


@dataclass
class _InFlightMessage:
    profile: TransportProfile
    flags: int
    frag_total: int
    created_at: float
    chunks: dict[int, bytes]
    buffered_bytes: int = 0


class FragmentReassembler:
    """Bounded, TTL-evicting, out-of-order reassembler with duplicate & conflict protection."""

    def __init__(
        self,
        *,
        max_inflight_messages: int = 128,
        max_total_buffered_bytes: int = 2_097_152,
        message_ttl_sec: float = 300.0,
        max_fragments_per_message: int = 256,
        completed_lru_size: int = 512,
    ) -> None:
        self._max_inflight = max_inflight_messages
        self._max_bytes = max_total_buffered_bytes
        self._ttl = message_ttl_sec
        self._max_frags = max_fragments_per_message
        self._completed_lru_size = completed_lru_size
        self._inflight: dict[bytes, _InFlightMessage] = {}
        self._completed: OrderedDict[bytes, float] = OrderedDict()
        self._total_buffered = 0
        self._duplicates_ignored = 0
        self._reassembled_count = 0
        self._crc_errors = 0

    def evict_expired(self, *, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else now
        expired = [mid for mid, st in self._inflight.items() if (ts - st.created_at) > self._ttl]
        for mid in expired:
            st = self._inflight.pop(mid)
            self._total_buffered -= st.buffered_bytes
        return len(expired)

    def ingest(self, raw_frame: bytes, *, now: float | None = None) -> bytes | None:
        ts = time.monotonic() if now is None else now
        self.evict_expired(now=ts)
        try:
            frame = decode_frame(raw_frame)
        except FrameCrcError:
            self._crc_errors += 1
            raise
        if frame.frag_total > self._max_frags:
            raise FrameMtuError(f"frag_total {frame.frag_total} exceeds limit {self._max_frags}")
        if frame.msg_id in self._completed:
            self._duplicates_ignored += 1
            return None

        st = self._inflight.get(frame.msg_id)
        if st is None:
            if len(self._inflight) >= self._max_inflight:
                raise ReassemblyCapacityError("Max in-flight messages exceeded")
            if self._total_buffered + len(frame.payload) > self._max_bytes:
                raise ReassemblyCapacityError("Max reassembler buffer bytes exceeded")
            st = _InFlightMessage(
                profile=frame.profile,
                flags=frame.flags,
                frag_total=frame.frag_total,
                created_at=ts,
                chunks={},
                buffered_bytes=0,
            )
            self._inflight[frame.msg_id] = st
        else:
            if (
                st.profile != frame.profile
                or st.flags != frame.flags
                or st.frag_total != frame.frag_total
            ):
                raise ReassemblyConflictError("Conflicting fragment metadata for msg_id")

        existing = st.chunks.get(frame.frag_idx)
        if existing is not None:
            if existing == frame.payload:
                self._duplicates_ignored += 1
                return None
            raise ReassemblyConflictError(f"Conflicting payload for fragment {frame.frag_idx}")

        if self._total_buffered + len(frame.payload) > self._max_bytes:
            raise ReassemblyCapacityError("Max reassembler buffer bytes exceeded")

        st.chunks[frame.frag_idx] = frame.payload
        st.buffered_bytes += len(frame.payload)
        self._total_buffered += len(frame.payload)

        if len(st.chunks) < st.frag_total:
            return None

        # Complete reassembly
        joined = b"".join(st.chunks[i] for i in range(st.frag_total))
        self._inflight.pop(frame.msg_id, None)
        self._total_buffered -= st.buffered_bytes
        self._completed[frame.msg_id] = ts
        if len(self._completed) > self._completed_lru_size:
            self._completed.popitem(last=False)

        if st.flags & FLAG_HAS_SHA256:
            if len(joined) < SHA256_SIZE:
                raise ReassemblyIntegrityError("Reassembled payload shorter than SHA-256 digest")
            payload, digest = joined[:-SHA256_SIZE], joined[-SHA256_SIZE:]
            if not hmac.compare_digest(hashlib.sha256(payload).digest(), digest):
                raise ReassemblyIntegrityError("SHA-256 integrity mismatch after reassembly")
            self._reassembled_count += 1
            return payload

        self._reassembled_count += 1
        return joined

    def stats(self) -> dict[str, int]:
        return {
            "inflight_messages": len(self._inflight),
            "buffered_bytes": self._total_buffered,
            "duplicates_ignored": self._duplicates_ignored,
            "reassembled_total": self._reassembled_count,
            "crc_errors_total": self._crc_errors,
        }
