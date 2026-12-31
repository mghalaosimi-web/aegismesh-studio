# AegisMesh Wire Interoperability Spec: `AEGIS-BIN-V1` ↔ `CBOR` / `COSE_Sign1`

**Document ID:** `AEGIS-RFC-0002` (Cycle 1 Hardening)  
**Target Links:** LoRaWAN (SF12 = 51 B / SF7 = 222 B), GSM SMS (160 chars / 134 B binary UDH), Air-Gapped QR (`AEGISQ1`, 40–240 B/frame).

---

## 1. Deterministic Type Mapping (`AEGIS-BIN-V1` ↔ `RFC 8949 CBOR`)

| Python Type | `AEGIS-BIN-V1` Tag | `RFC 8949 CBOR` Major / Encoding | Determinism & Hardening Rule |
| :--- | :--- | :--- | :--- |
| `None` | `0x00` | `0xF6` (Major 7, ai=22) | Canonical single byte |
| `False` / `True` | `0x01` / `0x02` | `0xF4` / `0xF5` | Must precede `int` check |
| `int` (`>= 0`) | `0x10` (`>Q`) | Major 0 (minimal width 1/2/3/5/9 B) | Small ints `0..23` take **1 byte** in CBOR |
| `int` (`< 0`) | `0x11` (`>Q`) | Major 1 (`-1 - n`, minimal width) | Exact negative preservation |
| `float` | `0x20` (`>d`) | `0xFB` (`>d`) | Rejects `NaN`/`Inf`; normalizes `-0.0` → `+0.0` |
| `bytes` | `0x30` + `u32` | Major 2 + minimal length | Bounds-checked against remaining buffer BEFORE allocation |
| `str` | `0x31` + `u32` | Major 3 + minimal length | Strict UTF-8 decode (`errors="strict"`) |
| `list` | `0x40` + `u32` | Major 4 + minimal count | Enforces `DEFAULT_MAX_DEPTH=32`, `DEFAULT_MAX_ITEMS=100,000` |
| `dict` | `0x50` + `u32` | Major 5 + sorted encoded keys | Rejects duplicate keys and out-of-order canonical keys |

---

## 2. `COSE_Sign1` (RFC 9052) Envelope for LoRa / SMS / QR

For ultra-low-bandwidth channels where JSON base64url overhead is prohibitive, AegisMesh supports `COSE_Sign1` (CBOR Tag `18`) using Ed25519 (`alg = -8`):

```text
Tag(18, [
  bstr(cbor({1: -8})),           # Protected header: alg = EdDSA
  {4: bstr(issuer_aegis_id)},    # Unprotected header: kid
  bstr(cbor(payload)),           # Binary CBOR payload (or AGZ1 compressed)
  bstr(ed25519_sig_64_bytes)     # Signature over ["Signature1", prot, aad, payload]
])
```

### Link MTU Chunking Profiles (`AEGISQ1`)
- **LoRa SF12 (51 B payload):** Split `COSE_Sign1` via `split_qr_chunks(cose_bytes, max_chunk_bytes=32)` or raw binary frame slices.
- **SMS GSM-7 (160 chars):** `AEGISQ1|<12-hex-id>|<i/N>|<b64url>` with `max_chunk_bytes=96` fits cleanly inside 1 single SMS segment (`<= 156 chars`).
- **QR Code Version 10-L (271 B):** `max_chunk_bytes=180` yields reliable mobile-camera scanning even on cracked screens or low-light prints.
