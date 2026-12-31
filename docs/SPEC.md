# AegisMesh Protocol Specification (`AEGIS-RFC-0001`)

**Status:** Standards Track (v0.1.0)  
**Keywords:** `MUST`, `MUST NOT`, `REQUIRED`, `SHOULD`, `MAY` are interpreted as described in RFC 2119.

---

## 1. Cryptographic Primitives & Encoding

- **Asymmetric Signature:** Ed25519 (RFC 8032), 32-byte private seed, 32-byte public key, 64-byte deterministic signature.
- **Cryptographic Hash:** SHA-256 (FIPS 180-4).
- **Binary-to-Text Encoding:** Base64url without padding (`=`), per RFC 4648 Section 5.
- **Canonical Serialization:** UTF-8 JSON with lexicographically sorted keys and no insignificant whitespace (`separators=(",", ":")`).
- **Payload Compression:** zlib (RFC 1950) level 9 prefixed with 4-byte magic header `0x41 0x47 0x5A 0x31` (`"AGZ1"`). Decompressors MUST enforce a maximum output ceiling (`MAX_DECOMPRESSED_BYTES = 4,194,304`).

---

## 2. Cryptographic Identity Format

Every node and credential issuer is uniquely identified by an **Aegis ID** derived deterministically from its raw 32-byte Ed25519 public key:

```text
aegis_id = "aegis:ed25519:" + hex(SHA-256(raw_public_key)[0:16])
```

- Implementations MUST validate that a peer's pinned raw public key hashes to its declared `aegis_id` before trusting any signature.

---

## 3. Signed Envelope Wire Format

All node-to-node data exchange payloads are wrapped in a **Signed Envelope**:

```json
{
  "version": "0.1",
  "msg_id": "uuid-v4-or-hex-id",
  "sender": "aegis:ed25519:<32-hex-chars>",
  "recipient": "aegis:ed25519:<32-hex-chars>",
  "timestamp": 1735600000,
  "nonce": "<base64url-16-random-bytes>",
  "compressed": true,
  "payload_b64": "<base64url-payload-bytes>",
  "payload_sha256": "<hex-sha256-of-raw-uncompressed-payload>",
  "sig": "<base64url-64-byte-ed25519-signature>"
}
```

### 3.1 Signing Input
The Ed25519 signature MUST be computed over the UTF-8 bytes of the canonical JSON object containing all fields **except** `sig`, prefixed with the domain separation string:

```text
signing_input = b"AEGIS-ENVELOPE-V1\n" + canonical_json(envelope_without_sig)
```

### 3.2 Verification Rules
A receiving node MUST execute these checks in order and abort on the first failure:
1. `version` MUST equal `"0.1"`.
2. `recipient` MUST equal the local node's `aegis_id`.
3. `sender` MUST exist in the local node's pinned trust store.
4. `|now - timestamp|` MUST be `<= max_skew_seconds` (default: `300` seconds).
5. `nonce` MUST NOT exist in the persistent `seen_nonces` table.
6. Ed25519 verification of `sig` over `signing_input` using the pinned sender public key MUST succeed.
7. Decompressed payload SHA-256 MUST equal `payload_sha256`.

---

## 4. Selective Disclosure Credential Format (`aegis+sd-jwt`)

Credentials follow an SD-JWT-compatible compact serialization using `~` as delimiter:

```text
<b64url(header)>.<b64url(payload)>.<b64url(ed25519_sig)>~<disc_1>~<disc_2>~...~
```

### 4.1 Header & Payload
- **Header:** `{"alg": "EdDSA", "typ": "aegis+sd-jwt", "kid": "<issuer_aegis_id>"}`
- **Payload:**
```json
{
  "iss": "aegis:ed25519:<issuer_hash>",
  "sub": "citizen:ye:987654321",
  "vct": "UniversityDegreeCredential",
  "iat": 1735600000,
  "exp": 1767136000,
  "rev_idx": 42,
  "_sd_alg": "sha-256",
  "_sd": ["<b64url(sha256(disc_1))>", "<b64url(sha256(disc_2))>"]
}
```

### 4.2 Disclosures
Each disclosure is a base64url-encoded canonical JSON 3-tuple:
```json
["<128-bit-random-salt>", "<claim_name>", "<claim_value>"]
```
- The issuer computes `digest = b64url(SHA-256(ascii(disclosure_b64)))` and places sorted digests in `_sd`.
- **Selective Presentation:** A holder constructs a presentation by keeping `header.payload.sig` unchanged and retaining ONLY the `~<disclosure>` segments corresponding to claims requested by the verifier.
- **Offline Verification:** The verifier checks the Ed25519 signature on `header.payload`, verifies `iat <= now <= exp`, hashes each presented disclosure to confirm membership in `_sd` (rejecting duplicates or unknown disclosures), and checks `rev_idx` against the issuer's signed `RevocationList` if supplied.

---

## 5. Offline Revocation Bitstring (`RevocationList`)

```json
{
  "version": "0.1",
  "iss": "aegis:ed25519:<issuer_hash>",
  "seq": 7,
  "iat": 1735600000,
  "size": 16384,
  "bitstring_z_b64": "<base64url-zlib-compressed-bitarray>",
  "sig": "<base64url-ed25519-signature>"
}
```
- Bit `i` is located at byte `i // 8`, bit mask `1 << (7 - (i % 8))` (big-endian bit order).
- `sig` signs `b"AEGIS-REVOCATION-V1\n" + canonical_json(list_without_sig)`.

---

## 6. Append-Only Merkle Tree (RFC 6962-Compatible)

- **Empty Tree Root:** `SHA-256(b"")`
- **Leaf Hash:** `H_leaf(d) = SHA-256(0x00 || d)`
- **Internal Node Hash:** `H_node(l, r) = SHA-256(0x01 || l || r)`
- **Split Point:** For `n > 1` leaves, let `k` be the largest power of two strictly less than `n` (`k = 2^floor(log2(n-1))`). `MTH(D[0:n]) = H_node(MTH(D[0:k]), MTH(D[k:n]))`.
- **Inclusion Proof (`PATH(m, D[0:n])`):** Proves leaf `m` is contained in tree of size `n` with root `R`.
- **Consistency Proof (`SUBPROOF(m, D[0:n], true)`):** Proves tree of size `n` with root `R_n` is a strict append-only extension of tree of size `m` (`0 < m <= n`) with root `R_m`.
