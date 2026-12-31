"""k-of-n Witness Quorum Rotation Governance & Verifiable Merkle Equivocation Alerts."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from aegismesh.core.codec import encode_canonical
from aegismesh.core.crypto import (
    AegisCryptoError,
    KeyPair,
    b64url_decode,
    b64url_encode,
    key_id_from_public,
    sha256_hex,
    sign_bytes,
    verify_bytes,
)
from aegismesh.core.witness import DOMAIN_STH, SignedTreeHead, WitnessError

DOMAIN_QUORUM_EPOCH = b"AEGIS-WITNESS-QUORUM-EPOCH-V1\x00"
DOMAIN_EQUIVOCATION_ALERT = b"AEGIS-EQUIVOCATION-ALERT-V1\x00"
GENESIS_HASH = "0" * 64


class QuorumRotationError(WitnessError):
    """Raised when a witness quorum epoch transition violates threshold or chain rules."""


class EquivocationProofError(WitnessError):
    """Raised when a Merkle equivocation fraud proof is forged or malformed."""


@dataclass(frozen=True)
class WitnessQuorumEpoch:
    """Cryptographically chained witness set configuration with k-of-n dual-quorum approvals."""

    epoch: int
    threshold: int
    witnesses: dict[str, bytes]  # witness_id -> 32-byte raw Ed25519 pubkey
    prev_epoch_hash: str
    issued_ts: int
    outgoing_approvals: dict[str, str] = field(default_factory=dict)  # old witness_id -> b64url sig
    incoming_approvals: dict[str, str] = field(default_factory=dict)  # new witness_id -> b64url sig

    def core_payload(self) -> dict[str, Any]:
        return {
            "epoch": self.epoch,
            "threshold": self.threshold,
            "witnesses": {wid: pk for wid, pk in sorted(self.witnesses.items())},
            "prev_epoch_hash": self.prev_epoch_hash,
            "issued_ts": self.issued_ts,
        }

    def epoch_hash(self) -> str:
        return sha256_hex(DOMAIN_QUORUM_EPOCH + encode_canonical(self.core_payload(), compress=False))

    def _validate_basic(self) -> None:
        if not isinstance(self.epoch, int) or isinstance(self.epoch, bool) or self.epoch < 1:
            raise QuorumRotationError("Epoch number must be a positive integer >= 1")
        if not self.witnesses:
            raise QuorumRotationError("Witness set cannot be empty")
        if (
            not isinstance(self.threshold, int)
            or isinstance(self.threshold, bool)
            or self.threshold < 1
            or self.threshold > len(self.witnesses)
        ):
            raise QuorumRotationError(
                f"Invalid threshold {self.threshold} for {len(self.witnesses)} witnesses"
            )
        if len(self.prev_epoch_hash) != 64:
            raise QuorumRotationError("prev_epoch_hash must be a 64-char hex SHA-256 digest")
        for wid, pk in self.witnesses.items():
            if len(pk) != 32:
                raise QuorumRotationError(f"Witness {wid!r} public key must be 32 bytes")
            if key_id_from_public(pk) != wid:
                raise QuorumRotationError(f"Witness ID {wid!r} does not match Ed25519 public key")

    @classmethod
    def create_genesis(
        cls,
        *,
        witness_keypairs: list[KeyPair],
        threshold: int,
        issued_ts: int | None = None,
    ) -> "WitnessQuorumEpoch":
        """Create and self-attest genesis witness epoch 1 (requires >= threshold witness PoPs)."""
        ts = int(time.time()) if issued_ts is None else int(issued_ts)
        witnesses = {kp.key_id: kp.public_key_raw for kp in witness_keypairs}
        draft = cls(
            epoch=1,
            threshold=threshold,
            witnesses=witnesses,
            prev_epoch_hash=GENESIS_HASH,
            issued_ts=ts,
        )
        draft._validate_basic()
        msg = DOMAIN_QUORUM_EPOCH + encode_canonical(draft.core_payload(), compress=False)
        approvals = {
            kp.key_id: b64url_encode(sign_bytes(kp.private_key_raw, msg))
            for kp in witness_keypairs
        }
        return cls(
            epoch=1,
            threshold=threshold,
            witnesses=witnesses,
            prev_epoch_hash=GENESIS_HASH,
            issued_ts=ts,
            outgoing_approvals={},
            incoming_approvals=approvals,
        )

    @classmethod
    def propose_rotation(
        cls,
        *,
        previous: "WitnessQuorumEpoch",
        new_witnesses: dict[str, bytes],
        new_threshold: int,
        outgoing_signers: list[KeyPair],
        incoming_signers: list[KeyPair],
        issued_ts: int | None = None,
    ) -> "WitnessQuorumEpoch":
        """Create a dual-quorum signed epoch transition from `previous` to `previous.epoch + 1`."""
        ts = max(int(time.time()), previous.issued_ts) if issued_ts is None else int(issued_ts)
        draft = cls(
            epoch=previous.epoch + 1,
            threshold=new_threshold,
            witnesses=dict(new_witnesses),
            prev_epoch_hash=previous.epoch_hash(),
            issued_ts=ts,
        )
        draft._validate_basic()
        msg = DOMAIN_QUORUM_EPOCH + encode_canonical(draft.core_payload(), compress=False)
        out_sigs = {
            kp.key_id: b64url_encode(sign_bytes(kp.private_key_raw, msg))
            for kp in outgoing_signers
        }
        in_sigs = {
            kp.key_id: b64url_encode(sign_bytes(kp.private_key_raw, msg))
            for kp in incoming_signers
        }
        return cls(
            epoch=draft.epoch,
            threshold=draft.threshold,
            witnesses=draft.witnesses,
            prev_epoch_hash=draft.prev_epoch_hash,
            issued_ts=draft.issued_ts,
            outgoing_approvals=out_sigs,
            incoming_approvals=in_sigs,
        )


def _count_valid_approvals(
    msg: bytes,
    approvals: dict[str, str],
    allowed_pubkeys: dict[str, bytes],
) -> set[str]:
    valid: set[str] = set()
    for wid, sig_b64 in approvals.items():
        pk = allowed_pubkeys.get(wid)
        if pk is None:
            continue
        try:
            sig = b64url_decode(sig_b64)
        except AegisCryptoError:
            continue
        if verify_bytes(pk, msg, sig):
            valid.add(wid)
    return valid


@dataclass(frozen=True)
class EquivocationAlert:
    """Self-verifying cryptographic fraud proof of a Merkle split-view attack."""

    log_id: str
    origin_pubkey: bytes
    sth_a: SignedTreeHead
    sth_b: SignedTreeHead
    reporter_id: str
    detected_ts: int
    reporter_sig_b64: str = ""

    @property
    def alert_id(self) -> str:
        roots = sorted([self.sth_a.merkle_root, self.sth_b.merkle_root])
        payload = {
            "log_id": self.log_id,
            "tree_size": self.sth_a.tree_size,
            "roots": roots,
        }
        return sha256_hex(DOMAIN_EQUIVOCATION_ALERT + encode_canonical(payload, compress=False))

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "log_id": self.log_id,
            "origin_pubkey_b64": b64url_encode(self.origin_pubkey),
            "sth_a": self.sth_a.to_dict(),
            "sth_b": self.sth_b.to_dict(),
            "reporter_id": self.reporter_id,
            "detected_ts": self.detected_ts,
            "reporter_sig_b64": self.reporter_sig_b64,
        }

    @classmethod
    def create(
        cls,
        *,
        origin_pubkey: bytes,
        sth_a: SignedTreeHead,
        sth_b: SignedTreeHead,
        reporter_keypair: KeyPair | None = None,
        detected_ts: int | None = None,
    ) -> "EquivocationAlert":
        ts = int(time.time()) if detected_ts is None else int(detected_ts)
        reporter_id = reporter_keypair.key_id if reporter_keypair else "anonymous"
        alert = cls(
            log_id=sth_a.log_id,
            origin_pubkey=origin_pubkey,
            sth_a=sth_a,
            sth_b=sth_b,
            reporter_id=reporter_id,
            detected_ts=ts,
            reporter_sig_b64="",
        )
        alert.verify(origin_pubkey)
        if reporter_keypair is not None:
            sig = sign_bytes(
                reporter_keypair.private_key_raw,
                DOMAIN_EQUIVOCATION_ALERT + alert.alert_id.encode("ascii"),
            )
            return cls(
                log_id=alert.log_id,
                origin_pubkey=alert.origin_pubkey,
                sth_a=alert.sth_a,
                sth_b=alert.sth_b,
                reporter_id=alert.reporter_id,
                detected_ts=alert.detected_ts,
                reporter_sig_b64=b64url_encode(sig),
            )
        return alert

    def verify(
        self,
        expected_origin_pubkey: bytes | None = None,
        *,
        reporter_pubkey: bytes | None = None,
    ) -> None:
        """Independently verify that both STHs were signed by the same origin with conflicting roots."""
        pub = expected_origin_pubkey if expected_origin_pubkey is not None else self.origin_pubkey
        if len(pub) != 32:
            raise EquivocationProofError("Origin public key must be 32 bytes")
        if self.origin_pubkey != pub:
            raise EquivocationProofError("Alert origin_pubkey does not match expected origin key")
        if self.sth_a.log_id != self.log_id or self.sth_b.log_id != self.log_id:
            raise EquivocationProofError("STH log_id mismatch in equivocation alert")
        if self.sth_a.tree_size != self.sth_b.tree_size:
            raise EquivocationProofError("Split-view alert requires identical tree_size on both STHs")
        if self.sth_a.merkle_root == self.sth_b.merkle_root:
            raise EquivocationProofError("No equivocation: both STHs have identical merkle_root")

        for label, sth in (("sth_a", self.sth_a), ("sth_b", self.sth_b)):
            msg = DOMAIN_STH + encode_canonical(sth.core_payload())
            try:
                sig = b64url_decode(sth.origin_sig_b64)
            except AegisCryptoError as exc:
                raise EquivocationProofError(f"Malformed signature in {label}") from exc
            if not verify_bytes(pub, msg, sig):
                raise EquivocationProofError(f"Invalid origin Ed25519 signature on {label}")

        if reporter_pubkey is not None:
            if not self.reporter_sig_b64:
                raise EquivocationProofError("Missing reporter signature")
            sig = b64url_decode(self.reporter_sig_b64)
            if not verify_bytes(
                reporter_pubkey,
                DOMAIN_EQUIVOCATION_ALERT + self.alert_id.encode("ascii"),
                sig,
            ):
                raise EquivocationProofError("Invalid reporter signature on equivocation alert")


class WitnessQuorumGovernor:
    """Tracks active witness quorum epoch, enforces dual-quorum rotations, and quarantines equivocating logs."""

    def __init__(self, genesis_epoch: WitnessQuorumEpoch) -> None:
        genesis_epoch._validate_basic()
        if genesis_epoch.epoch != 1 or genesis_epoch.prev_epoch_hash != GENESIS_HASH:
            raise QuorumRotationError("Genesis epoch must have epoch=1 and zero prev_epoch_hash")
        msg = DOMAIN_QUORUM_EPOCH + encode_canonical(genesis_epoch.core_payload(), compress=False)
        valid_in = _count_valid_approvals(msg, genesis_epoch.incoming_approvals, genesis_epoch.witnesses)
        if len(valid_in) < genesis_epoch.threshold:
            raise QuorumRotationError(
                f"Genesis epoch requires >= {genesis_epoch.threshold} witness PoP sigs, got {len(valid_in)}"
            )
        self.current: WitnessQuorumEpoch = genesis_epoch
        self.history: list[WitnessQuorumEpoch] = [genesis_epoch]
        self.quarantined_logs: dict[str, EquivocationAlert] = {}

    def apply_rotation(self, next_epoch: WitnessQuorumEpoch) -> None:
        """Validate and activate a dual-quorum witness rotation epoch."""
        next_epoch._validate_basic()
        if next_epoch.epoch != self.current.epoch + 1:
            raise QuorumRotationError(
                f"Non-sequential epoch {next_epoch.epoch}; expected {self.current.epoch + 1}"
            )
        expected_prev = self.current.epoch_hash()
        if next_epoch.prev_epoch_hash != expected_prev:
            raise QuorumRotationError("Broken epoch hash chain (prev_epoch_hash mismatch)")
        if next_epoch.issued_ts < self.current.issued_ts:
            raise QuorumRotationError(
                f"Epoch timestamp regression: {next_epoch.issued_ts} < {self.current.issued_ts}"
            )

        msg = DOMAIN_QUORUM_EPOCH + encode_canonical(next_epoch.core_payload(), compress=False)
        valid_out = _count_valid_approvals(msg, next_epoch.outgoing_approvals, self.current.witnesses)
        if len(valid_out) < self.current.threshold:
            raise QuorumRotationError(
                f"Insufficient outgoing quorum approvals: got {len(valid_out)}, need {self.current.threshold}"
            )

        valid_in = _count_valid_approvals(msg, next_epoch.incoming_approvals, next_epoch.witnesses)
        if len(valid_in) < next_epoch.threshold:
            raise QuorumRotationError(
                f"Insufficient incoming witness PoP approvals: got {len(valid_in)}, need {next_epoch.threshold}"
            )

        self.current = next_epoch
        self.history.append(next_epoch)

    def submit_equivocation_alert(
        self,
        alert: EquivocationAlert,
        expected_origin_pubkey: bytes | None = None,
    ) -> str:
        """Verify an EquivocationAlert fraud proof and quarantine the offending log_id."""
        alert.verify(expected_origin_pubkey)
        self.quarantined_logs[alert.log_id] = alert
        return alert.alert_id

    def is_log_quarantined(self, log_id: str) -> bool:
        return log_id in self.quarantined_logs


# ---------------------------------------------------------------------------
# Wave 3 (T13, T15): Strict Quorum Epoch State Machine & Ed25519 Webhook Dispatcher
# ---------------------------------------------------------------------------

import ipaddress
import json
import urllib.error
import urllib.parse
import urllib.request

DOMAIN_WEBHOOK_EVENT = b"AEGIS-WEBHOOK-EVENT-V1\x00"


class WebhookSecurityError(WitnessError):
    """Raised when a webhook target violates SSRF allowlist policy."""


def _validate_webhook_url(url: str, *, allow_loopback: bool = True) -> None:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise WebhookSecurityError("Webhook URL must include a hostname")
    if scheme == "https":
        pass
    elif scheme == "http" and allow_loopback and host in {"127.0.0.1", "localhost", "::1"}:
        pass
    else:
        raise WebhookSecurityError(f"Disallowed webhook scheme or non-HTTPS target: {url!r}")
    # Block cloud metadata / link-local / private IPs (except explicit loopback)
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback and allow_loopback:
            return
        if ip.is_link_local or ip.is_private or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise WebhookSecurityError(f"SSRF blocked private/link-local webhook IP: {host}")
    except ValueError:
        if host.endswith(".internal") or host == "metadata.google.internal":
            raise WebhookSecurityError(f"SSRF blocked internal metadata host: {host}")


def verify_webhook_signature(
    body_bytes: bytes,
    timestamp_str: str,
    sig_b64: str,
    public_key_raw: bytes,
) -> bool:
    """Verify Ed25519 signature sent in X-Aegis-Signature over timestamp + body."""
    try:
        sig = b64url_decode(sig_b64)
    except AegisCryptoError:
        return False
    msg = DOMAIN_WEBHOOK_EVENT + timestamp_str.encode("ascii") + b"\n" + body_bytes
    return verify_bytes(public_key_raw, msg, sig)


class SignedWebhookDispatcher:
    """Stdlib-only Ed25519-signed alert webhook dispatcher with SSRF allowlist & exponential backoff."""

    def __init__(
        self,
        signer_keypair: KeyPair,
        *,
        allow_loopback: bool = True,
        max_retries: int = 3,
        backoff_base_sec: float = 0.05,
        timeout_sec: float = 3.0,
    ) -> None:
        self._kp = signer_keypair
        self._allow_loopback = allow_loopback
        self._max_retries = max(1, max_retries)
        self._backoff_base = max(0.0, backoff_base_sec)
        self._timeout = timeout_sec

    def dispatch(self, url: str, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        _validate_webhook_url(url, allow_loopback=self._allow_loopback)
        body = json.dumps(
            {"event_type": event_type, "payload": payload},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        ts_str = str(int(time.time()))
        sig = sign_bytes(
            self._kp.private_key_raw,
            DOMAIN_WEBHOOK_EVENT + ts_str.encode("ascii") + b"\n" + body,
        )
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "X-Aegis-Key-Id": self._kp.key_id,
            "X-Aegis-Timestamp": ts_str,
            "X-Aegis-Signature": b64url_encode(sig),
            "User-Agent": "AegisMesh-Webhook/2.2",
        }
        last_status = 0
        last_error = ""
        for attempt in range(1, self._max_retries + 1):
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                    return {
                        "delivered": True,
                        "status": resp.status,
                        "attempts": attempt,
                        "url": url,
                    }
            except urllib.error.HTTPError as exc:
                last_status = exc.code
                last_error = str(exc)
                if exc.code < 500 and exc.code != 429:
                    break
            except Exception as exc:
                last_error = str(exc)
            if attempt < self._max_retries and self._backoff_base > 0:
                time.sleep(self._backoff_base * (2 ** (attempt - 1)))
        return {
            "delivered": False,
            "status": last_status,
            "attempts": self._max_retries,
            "error": last_error,
            "url": url,
        }


class QuorumEpochStateMachine:
    """Enforces monotonic witness epoch transitions, Sybil-key prevention, and minimum threshold floor."""

    def __init__(self, genesis: WitnessQuorumEpoch, *, min_threshold_floor: int = 1) -> None:
        genesis._validate_basic()
        if genesis.epoch != 1:
            raise QuorumRotationError("Genesis epoch must be 1")
        if genesis.threshold < min_threshold_floor:
            raise QuorumRotationError("Genesis threshold below min_threshold_floor")
        self._min_floor = min_threshold_floor
        self._current = genesis
        self._history: list[WitnessQuorumEpoch] = [genesis]

    @property
    def current(self) -> WitnessQuorumEpoch:
        return self._current

    def apply_rotation(self, candidate: WitnessQuorumEpoch) -> WitnessQuorumEpoch:
        candidate._validate_basic()
        if candidate.epoch != self._current.epoch + 1:
            raise QuorumRotationError(
                f"Epoch skip or rollback rejected: expected {self._current.epoch + 1}, got {candidate.epoch}"
            )
        if candidate.prev_epoch_hash != self._current.epoch_hash():
            raise QuorumRotationError("prev_epoch_hash mismatch in epoch transition")
        if candidate.threshold < self._min_floor:
            raise QuorumRotationError(
                f"Threshold downgrade rejected: {candidate.threshold} < floor {self._min_floor}"
            )
        # Prevent Sybil duplicate raw public keys across distinct IDs
        if len(set(candidate.witnesses.values())) != len(candidate.witnesses):
            raise QuorumRotationError("Duplicate raw Ed25519 public key detected in witness set (Sybil)")

        msg = DOMAIN_QUORUM_EPOCH + encode_canonical(candidate.core_payload(), compress=False)
        out_valid = _count_valid_approvals(msg, candidate.outgoing_approvals, self._current.witnesses)
        in_valid = _count_valid_approvals(msg, candidate.incoming_approvals, candidate.witnesses)
        if len(out_valid) < self._current.threshold:
            raise QuorumRotationError(
                f"Insufficient outgoing approvals: {len(out_valid)} < {self._current.threshold}"
            )
        if len(in_valid) < candidate.threshold:
            raise QuorumRotationError(
                f"Insufficient incoming approvals: {len(in_valid)} < {candidate.threshold}"
            )
        self._current = candidate
        self._history.append(candidate)
        return candidate
