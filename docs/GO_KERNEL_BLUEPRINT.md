# AegisMesh Go Reference Kernel Blueprint (`AEGIS-RFC-0001` & `AEGIS-RFC-0002` Wire-Compatible)

**Target Runtime:** Go 1.22+ (Single Static Binary, `CGO_ENABLED=0`, `linux/amd64`, `linux/arm64`, `windows/amd64`)  
**Wire Compatibility:** 100% interoperable with Python `aegismesh` v0.2.0+ and Zero-Dependency JS Offline Verifier.

## 1. Repository & Package Architecture

```text
aegismesh-go/
├── cmd/aegismesh/main.go          # CLI: keygen, issue, verify, send, sync, audit, pack, relay
├── pkg/
│   ├── crypto/                    # crypto/ed25519, crypto/sha256, SD-JWT, AGZ1 zlib, RevocationList
│   ├── envelope/                  # AEGIS-ENVELOPE-V1 signed envelopes, ±300s clock skew guard
│   ├── codec/                     # AEGIS-BIN-V1 deterministic binary codec + AEGISQ1 QR framing
│   ├── cbor/                      # RFC 8949 Deterministic CBOR + RFC 9052 COSE_Sign1 (alg=-8)
│   ├── merkle/                    # RFC 6962 Append-Only Merkle Tree (Inclusion & Consistency Proofs)
│   ├── bundle/                    # .aegispack (AEGP) pre-decompression signature & zip-bomb guard
│   ├── relay/                     # .aegispack Multi-Hop Relay (AEGR) custody chain & loop guard
│   ├── governance/                # k-of-n Witness Quorum Rotation + EquivocationAlert fraud proofs
│   ├── queue/                     # Pure-Go SQLite WAL (modernc.org/sqlite) Outbox, DLQ, Circuit Breaker
│   └── sync/                      # Adaptive 2G / Satellite / Air-Gapped profiles + Prometheus /metrics
└── testdata/golden_vectors.json   # Shared cross-runtime parity vectors (Python <-> JS <-> Go)
```

## 2. Exact Wire Constants & Domain Separation (Must Match Python Byte-for-Byte)

| Protocol Artifact | Exact Domain / Magic Prefix | Canonical Serialization |
| :--- | :--- | :--- |
| Aegis Node ID | `aegis:ed25519:<hex(sha256(pub32))[:32]>` | 32-byte raw Ed25519 public key |
| Signed Envelope | `"AEGIS-ENVELOPE-V1\n"` | RFC 8785 subset sorted-key UTF-8 JSON |
| Revocation Bitstring | `"AEGIS-REVOCATION-V1\n"` + `AGZ1` + zlib | `bitstring_z_b64` (MSB-first bit indexing) |
| Revocation Checkpoint | `"AEGIS-REV-CHECKPOINT-V2\x00"` | `AEGIS-BIN-V1` uncompressed |
| Merkle Leaf / Node | `0x00 \|\| leaf_bytes` / `0x01 \|\| L \|\| R` | RFC 6962 SHA-256 |
| Signed Tree Head (STH) | `"AEGIS-STH-V1\x00"` | `AEGIS-BIN-V1` canonical |
| Witness Co-Signature | `"AEGIS-WITNESS-COSIG-V1\x00"` | `AEGIS-BIN-V1` canonical |
| Witness Quorum Epoch | `"AEGIS-WITNESS-QUORUM-EPOCH-V1\x00"` | `AEGIS-BIN-V1` uncompressed |
| `.aegispack` Header | `AEGP` (`>4sHHBBIIH`, 20 bytes) + `"AEGIS-PACK-V1\x00"` | Ed25519 over `SHA256(hdr \|\| manifest \|\| payload)` |
| Multi-Hop Relay | `AEGR` + `"AEGIS-RELAY-ROUTE-V1\x00"` / `"AEGIS-RELAY-HOP-V1\x00"` | Sorted-key UTF-8 JSON |
| Binary Wire Codec | `AB1\x00` (`0x00` raw / `0x01` zlib) | Depth ceiling `32`, item ceiling `100,000` |

## 3. Core Go Interfaces (Zero-CGO Design)

```go
package bundle

const (
    Magic          = "AEGP"
    HeaderSize     = 20
    Ed25519SigSize = 64
    DomainPackV1   = "AEGIS-PACK-V1\x00"
)

// VerifyAndUnpack MUST verify the Ed25519 signature over SHA-256(header||manifest||wirePayload)
// BEFORE invoking compress/zlib decompression, enforcing MaxExpansionRatio <= 20.
func VerifyAndUnpack(raw []byte, trustedIssuers map[string]ed25519.PublicKey, nowMs int64) (*Manifest, *Payload, error)
```

## 4. Performance & Deployment Targets
- **Offline Ed25519 SD-JWT Verification:** `< 0.05 ms` (`> 20,000 verifications/sec` per core).
- **Binary Footprint:** `< 14 MB` stripped static binary (`-ldflags="-s -w"`), `< 12 MB` idle RSS on Raspberry Pi / edge routers.
- **Zero-Trust Cross-Language CI Gate:** `go test ./...` MUST pass 100% of `tests/golden_vectors.json` alongside Python `pytest` and Node `verify_golden_parity.mjs`.
