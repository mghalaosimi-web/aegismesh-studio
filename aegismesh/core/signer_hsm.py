"""Pluggable Signer, Isolated PKCS#11 HSM Bridge & PQ-Hybrid Composite Envelope (v2.0.0)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, ClassVar, Literal, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class SignerError(Exception):
    """Base error for AegisMesh v2 signer & HSM subsystem."""


class KeySlotError(SignerError):
    """Invalid, locked, or missing HSM key slot."""


class SessionAuthError(SignerError):
    """Missing, unauthenticated, locked-out, or expired HSM session."""


class KeyExpiredError(SignerError):
    """Signing attempted with an expired key."""


class AlgorithmPinningError(SignerError):
    """Algorithm downgrade, stripping, or unpinned suite detected."""


class EnvelopeValidationError(SignerError):
    """Malformed or cryptographically invalid PQ-hybrid envelope."""


class KeyAlgorithm(str, Enum):
    ED25519 = "EdDSA"
    ML_DSA_44_ED25519_SIM = "X-Aegis-ML-DSA-44-Ed25519-Sim"
    ML_DSA_44_ED25519 = "ML-DSA-44-Ed25519"
    ML_DSA_65_ED25519 = "ML-DSA-65-Ed25519"


class PQCompanionScheme(str, Enum):
    HMAC_SHA512_DOMAIN_SIM = "X-Aegis-HMAC-SHA512-DRBG-Sim"
    ML_DSA_44 = "ML-DSA-44"
    ML_DSA_65 = "ML-DSA-65"
    SLH_DSA_SHA2_128S = "SLH-DSA-SHA2-128s"


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _pub_raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _priv_raw(priv: Ed25519PrivateKey) -> bytes:
    return priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


@dataclass(frozen=True, slots=True)
class KeyMetadata:
    kid: str
    algorithm: KeyAlgorithm
    public_key_raw: bytes
    created_at: datetime
    expires_at: datetime | None = None
    warn_before_days: int = 30
    extractable: bool = False
    is_hardware_backed: bool = False


@dataclass(frozen=True, slots=True)
class ExpiryAlert:
    kid: str
    expires_at: datetime
    days_remaining: float
    severity: Literal["WARNING", "CRITICAL", "EXPIRED"]


@dataclass(frozen=True, slots=True)
class HSMAuditRecord:
    seq: int
    timestamp_utc: str
    slot_id: int
    kid: str
    operation: Literal[
        "OPEN_SESSION",
        "LOGIN",
        "LOGOUT",
        "CLOSE_SESSION",
        "SIGN",
        "VERIFY",
        "GEN_KEY",
        "DESTROY_KEY",
    ]
    digest_sha256: str
    success: bool


@dataclass(frozen=True, slots=True)
class PQHybridEnvelope:
    version: Literal["2.0"]
    alg: KeyAlgorithm
    kid: str
    pq_scheme: PQCompanionScheme
    prehash_alg: Literal["SHA-512"]
    domain_prefix: str
    context_label: str
    is_pq_production: bool
    ed25519_sig_b64u: str
    pq_sig_b64u: str
    created_at_utc: str

    def to_canonical_json(self) -> bytes:
        obj = {
            "version": self.version,
            "alg": self.alg.value,
            "kid": self.kid,
            "pq_scheme": self.pq_scheme.value,
            "prehash_alg": self.prehash_alg,
            "domain_prefix": self.domain_prefix,
            "context_label": self.context_label,
            "is_pq_production": self.is_pq_production,
            "ed25519_sig_b64u": self.ed25519_sig_b64u,
            "pq_sig_b64u": self.pq_sig_b64u,
            "created_at_utc": self.created_at_utc,
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PQHybridEnvelope":
        try:
            alg = KeyAlgorithm(data["alg"])
            pq_scheme = PQCompanionScheme(data["pq_scheme"])
        except (KeyError, ValueError) as exc:
            raise AlgorithmPinningError(f"Unsupported algorithm or scheme: {exc}") from exc
        return cls(
            version=data["version"],
            alg=alg,
            kid=data["kid"],
            pq_scheme=pq_scheme,
            prehash_alg=data["prehash_alg"],
            domain_prefix=data["domain_prefix"],
            context_label=data["context_label"],
            is_pq_production=bool(data["is_pq_production"]),
            ed25519_sig_b64u=data["ed25519_sig_b64u"],
            pq_sig_b64u=data["pq_sig_b64u"],
            created_at_utc=data["created_at_utc"],
        )


class SignerProvider(ABC):
    """Unified signer interface supporting software keys, HSM slots, and composite envelopes."""

    @property
    @abstractmethod
    def key_metadata(self) -> KeyMetadata: ...

    @abstractmethod
    def sign(self, message: bytes, *, now: datetime | None = None) -> bytes: ...

    @abstractmethod
    def verify(self, message: bytes, signature: bytes) -> bool: ...

    @abstractmethod
    def public_key_bytes(self) -> bytes: ...

    def check_expiry(self, now: datetime | None = None) -> ExpiryAlert | None:
        meta = self.key_metadata
        if meta.expires_at is None:
            return None
        current = now or _utc_now()
        delta_days = (meta.expires_at - current).total_seconds() / 86400.0
        if delta_days <= 0:
            return ExpiryAlert(meta.kid, meta.expires_at, delta_days, "EXPIRED")
        if delta_days <= 7.0:
            return ExpiryAlert(meta.kid, meta.expires_at, delta_days, "CRITICAL")
        if delta_days <= float(meta.warn_before_days):
            return ExpiryAlert(meta.kid, meta.expires_at, delta_days, "WARNING")
        return None


class SoftwareEd25519Signer(SignerProvider):
    """In-memory Ed25519 signer backed by cryptography.Ed25519PrivateKey."""

    def __init__(
        self,
        private_key: Ed25519PrivateKey | None = None,
        *,
        kid: str | None = None,
        expires_at: datetime | None = None,
        warn_before_days: int = 30,
    ) -> None:
        self._priv = private_key or Ed25519PrivateKey.generate()
        self._pub = self._priv.public_key()
        pub_bytes = _pub_raw(self._pub)
        resolved_kid = kid or f"aegis:ed25519:{hashlib.sha256(pub_bytes).hexdigest()[:16]}"
        self._meta = KeyMetadata(
            kid=resolved_kid,
            algorithm=KeyAlgorithm.ED25519,
            public_key_raw=pub_bytes,
            created_at=_utc_now(),
            expires_at=expires_at,
            warn_before_days=warn_before_days,
            extractable=True,
            is_hardware_backed=False,
        )

    @classmethod
    def from_raw_seed(
        cls,
        seed: bytes,
        *,
        kid: str | None = None,
        expires_at: datetime | None = None,
    ) -> "SoftwareEd25519Signer":
        if len(seed) != 32:
            raise SignerError("Ed25519 raw seed must be exactly 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(seed), kid=kid, expires_at=expires_at)

    @property
    def key_metadata(self) -> KeyMetadata:
        return self._meta

    def public_key_bytes(self) -> bytes:
        return self._meta.public_key_raw

    def sign(self, message: bytes, *, now: datetime | None = None) -> bytes:
        alert = self.check_expiry(now=now)
        if alert is not None and alert.severity == "EXPIRED":
            raise KeyExpiredError(f"Key {self._meta.kid} expired at {self._meta.expires_at}")
        return self._priv.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        if len(signature) != 64:
            return False
        try:
            self._pub.verify(signature, message)
            return True
        except InvalidSignature:
            return False


@dataclass
class _SessionState:
    token: str
    logged_in: bool
    expires_monotonic: float


class MockPKCS11HSMBridge(SignerProvider):
    """
    Isolated PKCS#11-style HSM slot bridge backed by real Ed25519PrivateKey objects.
    Private keys are never exported; PIN checks are constant-time with lockout;
    sessions use monotonic TTLs and every operation is recorded in a monotonic audit log.
    """

    def __init__(
        self,
        slot_id: int = 0,
        *,
        user_pin: str,
        so_pin: str | None = None,
        max_pin_attempts: int = 3,
        session_ttl_seconds: float = 300.0,
    ) -> None:
        if not user_pin:
            raise SessionAuthError("user_pin must be non-empty")
        self._slot_id = slot_id
        self._user_pin_bytes = user_pin.encode("utf-8")
        self._so_pin_bytes = (so_pin or f"SO-{user_pin}").encode("utf-8")
        self._max_pin_attempts = max(1, max_pin_attempts)
        self._session_ttl_seconds = float(session_ttl_seconds)
        self._failed_pin_attempts = 0
        self._locked_out = False
        self._lock = threading.RLock()
        self._sessions: dict[str, _SessionState] = {}
        self._active_session_token: str | None = None
        self._keys: dict[str, tuple[Ed25519PrivateKey, KeyMetadata]] = {}
        self._selected_kid: str | None = None
        self._audit_seq = 0
        self._audit_log: list[HSMAuditRecord] = []

    def _record_audit(
        self,
        operation: HSMAuditRecord.__annotations__["operation"],  # type: ignore[valid-type]
        kid: str,
        digest_input: bytes,
        success: bool,
    ) -> None:
        self._audit_seq += 1
        self._audit_log.append(
            HSMAuditRecord(
                seq=self._audit_seq,
                timestamp_utc=_utc_now().isoformat(),
                slot_id=self._slot_id,
                kid=kid,
                operation=operation,  # type: ignore[arg-type]
                digest_sha256=hashlib.sha256(digest_input).hexdigest(),
                success=success,
            )
        )

    def _require_logged_in_session(self, session_token: str | None = None) -> _SessionState:
        tok = session_token or self._active_session_token
        if not tok or tok not in self._sessions:
            raise SessionAuthError("No active HSM session")
        sess = self._sessions[tok]
        if time.monotonic() > sess.expires_monotonic:
            sess.logged_in = False
            raise SessionAuthError("HSM session expired")
        if not sess.logged_in:
            raise SessionAuthError("HSM session not authenticated")
        return sess

    def open_session(self) -> str:
        with self._lock:
            tok = secrets.token_hex(24)
            self._sessions[tok] = _SessionState(
                token=tok,
                logged_in=False,
                expires_monotonic=time.monotonic() + self._session_ttl_seconds,
            )
            self._active_session_token = tok
            self._record_audit("OPEN_SESSION", self._selected_kid or "-", b"open", True)
            return tok

    def login(self, session_token: str, pin: str) -> None:
        with self._lock:
            if self._locked_out:
                self._record_audit("LOGIN", self._selected_kid or "-", b"locked", False)
                raise SessionAuthError("HSM slot locked out after excessive invalid PIN attempts")
            sess = self._sessions.get(session_token)
            if sess is None or time.monotonic() > sess.expires_monotonic:
                self._record_audit("LOGIN", self._selected_kid or "-", b"invalid-session", False)
                raise SessionAuthError("Invalid or expired session")
            if not hmac.compare_digest(pin.encode("utf-8"), self._user_pin_bytes):
                self._failed_pin_attempts += 1
                if self._failed_pin_attempts >= self._max_pin_attempts:
                    self._locked_out = True
                self._record_audit("LOGIN", self._selected_kid or "-", b"bad-pin", False)
                raise SessionAuthError("Invalid HSM user PIN")
            self._failed_pin_attempts = 0
            sess.logged_in = True
            self._active_session_token = session_token
            self._record_audit("LOGIN", self._selected_kid or "-", b"ok", True)

    def logout(self, session_token: str) -> None:
        with self._lock:
            sess = self._sessions.get(session_token)
            if sess:
                sess.logged_in = False
            self._record_audit("LOGOUT", self._selected_kid or "-", b"logout", True)

    def close_session(self, session_token: str) -> None:
        with self._lock:
            self._sessions.pop(session_token, None)
            if self._active_session_token == session_token:
                self._active_session_token = None
            self._record_audit("CLOSE_SESSION", self._selected_kid or "-", b"close", True)

    def activate_session(self, session_token: str) -> None:
        with self._lock:
            if session_token not in self._sessions:
                raise SessionAuthError("Unknown session token")
            self._active_session_token = session_token

    def generate_ed25519_key(
        self,
        label: str,
        *,
        expires_at: datetime | None = None,
        warn_before_days: int = 30,
    ) -> KeyMetadata:
        with self._lock:
            self._require_logged_in_session()
            priv = Ed25519PrivateKey.generate()
            pub_bytes = _pub_raw(priv.public_key())
            kid = f"hsm://slot-{self._slot_id}/{label}:{hashlib.sha256(pub_bytes).hexdigest()[:12]}"
            meta = KeyMetadata(
                kid=kid,
                algorithm=KeyAlgorithm.ED25519,
                public_key_raw=pub_bytes,
                created_at=_utc_now(),
                expires_at=expires_at,
                warn_before_days=warn_before_days,
                extractable=False,
                is_hardware_backed=True,
            )
            self._keys[kid] = (priv, meta)
            self._selected_kid = kid
            self._record_audit("GEN_KEY", kid, pub_bytes, True)
            return meta

    def select_key(self, kid: str) -> KeyMetadata:
        with self._lock:
            if kid not in self._keys:
                raise KeySlotError(f"Key handle not found in slot {self._slot_id}: {kid}")
            self._selected_kid = kid
            return self._keys[kid][1]

    def destroy_key(self, kid: str, *, so_pin: str) -> None:
        with self._lock:
            if not hmac.compare_digest(so_pin.encode("utf-8"), self._so_pin_bytes):
                self._record_audit("DESTROY_KEY", kid, b"bad-so-pin", False)
                raise SessionAuthError("Invalid Security Officer PIN")
            if kid not in self._keys:
                raise KeySlotError(f"Key handle not found: {kid}")
            del self._keys[kid]
            if self._selected_kid == kid:
                self._selected_kid = None
            self._record_audit("DESTROY_KEY", kid, kid.encode("utf-8"), True)

    @property
    def key_metadata(self) -> KeyMetadata:
        with self._lock:
            if not self._selected_kid or self._selected_kid not in self._keys:
                raise KeySlotError("No key selected in HSM slot")
            return self._keys[self._selected_kid][1]

    def public_key_bytes(self) -> bytes:
        return self.key_metadata.public_key_raw

    def sign(self, message: bytes, *, now: datetime | None = None) -> bytes:
        with self._lock:
            self._require_logged_in_session()
            if not self._selected_kid or self._selected_kid not in self._keys:
                raise KeySlotError("No key selected in HSM slot")
            priv, meta = self._keys[self._selected_kid]
            alert = self.check_expiry(now=now)
            if alert is not None and alert.severity == "EXPIRED":
                self._record_audit("SIGN", meta.kid, message, False)
                raise KeyExpiredError(f"HSM key {meta.kid} expired at {meta.expires_at}")
            sig = priv.sign(message)
            self._record_audit("SIGN", meta.kid, message, True)
            return sig

    def verify(self, message: bytes, signature: bytes) -> bool:
        with self._lock:
            meta = self.key_metadata
            if len(signature) != 64:
                self._record_audit("VERIFY", meta.kid, message, False)
                return False
            pub = Ed25519PublicKey.from_public_bytes(meta.public_key_raw)
            try:
                pub.verify(signature, message)
                self._record_audit("VERIFY", meta.kid, message, True)
                return True
            except InvalidSignature:
                self._record_audit("VERIFY", meta.kid, message, False)
                return False

    @property
    def audit_count(self) -> int:
        with self._lock:
            return self._audit_seq

    def get_audit_log(self, *, since_seq: int = 0) -> tuple[HSMAuditRecord, ...]:
        with self._lock:
            return tuple(rec for rec in self._audit_log if rec.seq > since_seq)

    def get_expiry_alerts(self, now: datetime | None = None) -> list[ExpiryAlert]:
        with self._lock:
            current = now or _utc_now()
            alerts: list[ExpiryAlert] = []
            for _, meta in self._keys.values():
                if meta.expires_at is None:
                    continue
                delta_days = (meta.expires_at - current).total_seconds() / 86400.0
                if delta_days <= 0:
                    alerts.append(ExpiryAlert(meta.kid, meta.expires_at, delta_days, "EXPIRED"))
                elif delta_days <= 7.0:
                    alerts.append(ExpiryAlert(meta.kid, meta.expires_at, delta_days, "CRITICAL"))
                elif delta_days <= float(meta.warn_before_days):
                    alerts.append(ExpiryAlert(meta.kid, meta.expires_at, delta_days, "WARNING"))
            return alerts


class PQCompanionBackend(Protocol):
    scheme: PQCompanionScheme
    is_production_pq: bool

    def sign_mprime(self, m_prime: bytes, context_label: bytes) -> bytes: ...

    def verify_mprime(self, m_prime: bytes, signature: bytes, context_label: bytes) -> bool: ...


class HMACSHA512SimBackend:
    """
    Stdlib-only keyed companion stand-in for testing composite PQ framing.
    Explicitly marked is_production_pq = False so verifiers never mistake it for FIPS 204 ML-DSA.
    """

    scheme: PQCompanionScheme = PQCompanionScheme.HMAC_SHA512_DOMAIN_SIM
    is_production_pq: bool = False

    def __init__(self, secret_key: bytes) -> None:
        if len(secret_key) < 32:
            raise SignerError("Companion secret key must be >= 32 bytes")
        self._secret_key = secret_key

    @classmethod
    def derive_from_ed25519_seed(
        cls,
        ed25519_seed: bytes,
        *,
        info: bytes = b":pq-sim-key",
    ) -> "HMACSHA512SimBackend":
        if len(ed25519_seed) != 32:
            raise SignerError("Ed25519 seed must be 32 bytes")
        derived = hashlib.sha256(ed25519_seed + info).digest()
        return cls(derived)

    def sign_mprime(self, m_prime: bytes, context_label: bytes) -> bytes:
        return hmac.new(self._secret_key, m_prime, hashlib.sha512).digest()

    def verify_mprime(self, m_prime: bytes, signature: bytes, context_label: bytes) -> bool:
        expected = self.sign_mprime(m_prime, context_label)
        return len(signature) == 64 and hmac.compare_digest(expected, signature)


class PQHybridSignerEnvelope:
    """
    Composite signature envelope aligned with draft-ietf-jose-pq-composite-sigs-07:
      M' = CompositeAlgorithmSignatures2025 || label || 0x00 || SHA-512(message)
    Enforces strict algorithm pinning and AND-verification semantics.
    """

    DOMAIN_PREFIX: ClassVar[bytes] = b"CompositeAlgorithmSignatures2025"

    def __init__(
        self,
        classical_signer: SignerProvider,
        pq_backend: PQCompanionBackend,
        *,
        pinned_alg: KeyAlgorithm = KeyAlgorithm.ML_DSA_44_ED25519_SIM,
        context_label: bytes = b"AegisMesh-Composite-ML-DSA-44-Ed25519-Sim-v1",
    ) -> None:
        if pinned_alg == KeyAlgorithm.ED25519:
            raise AlgorithmPinningError("PQHybridSignerEnvelope requires a composite algorithm")
        self._classical = classical_signer
        self._pq = pq_backend
        self._pinned_alg = pinned_alg
        self._context_label = context_label

    @classmethod
    def build_mprime(cls, message: bytes, context_label: bytes) -> bytes:
        prehash = hashlib.sha512(message).digest()
        return cls.DOMAIN_PREFIX + context_label + b"\x00" + prehash

    def sign_envelope(self, message: bytes, *, now: datetime | None = None) -> PQHybridEnvelope:
        m_prime = self.build_mprime(message, self._context_label)
        ed_sig = self._classical.sign(m_prime, now=now)
        pq_sig = self._pq.sign_mprime(m_prime, self._context_label)
        return PQHybridEnvelope(
            version="2.0",
            alg=self._pinned_alg,
            kid=self._classical.key_metadata.kid,
            pq_scheme=self._pq.scheme,
            prehash_alg="SHA-512",
            domain_prefix=self.DOMAIN_PREFIX.decode("ascii"),
            context_label=self._context_label.decode("utf-8"),
            is_pq_production=self._pq.is_production_pq,
            ed25519_sig_b64u=_b64u_encode(ed_sig),
            pq_sig_b64u=_b64u_encode(pq_sig),
            created_at_utc=(now or _utc_now()).isoformat(),
        )

    def verify_envelope(
        self,
        message: bytes,
        envelope: PQHybridEnvelope,
        *,
        allowed_algs: frozenset[KeyAlgorithm],
        require_production_pq: bool = False,
    ) -> bool:
        if envelope.alg not in allowed_algs or envelope.alg == KeyAlgorithm.ED25519:
            raise AlgorithmPinningError(f"Rejected unpinned or downgraded algorithm: {envelope.alg}")
        if require_production_pq and not envelope.is_pq_production:
            raise AlgorithmPinningError("Production PQ signature required; simulation backend rejected")
        if (
            envelope.domain_prefix != self.DOMAIN_PREFIX.decode("ascii")
            or envelope.context_label.encode("utf-8") != self._context_label
            or envelope.prehash_alg != "SHA-512"
        ):
            raise EnvelopeValidationError("Domain prefix, context label, or prehash algorithm mismatch")
        try:
            ed_sig = _b64u_decode(envelope.ed25519_sig_b64u)
            pq_sig = _b64u_decode(envelope.pq_sig_b64u)
        except Exception as exc:
            raise EnvelopeValidationError("Malformed base64url signature bytes") from exc
        if len(ed_sig) != 64:
            return False
        m_prime = self.build_mprime(message, self._context_label)
        # Strict AND semantics: BOTH classical Ed25519 AND companion PQ signature MUST pass
        ed_ok = self._classical.verify(m_prime, ed_sig)
        pq_ok = self._pq.verify_mprime(m_prime, pq_sig, self._context_label)
        return bool(ed_ok and pq_ok)

    @staticmethod
    def to_compact_composite_bytes(envelope: PQHybridEnvelope) -> bytes:
        return _b64u_decode(envelope.ed25519_sig_b64u) + _b64u_decode(envelope.pq_sig_b64u)
