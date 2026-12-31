"""RFC 6962-compatible Append-Only Merkle Tree with Inclusion & Consistency Proofs."""

from __future__ import annotations

import hashlib


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hash_leaf(data: bytes) -> bytes:
    """Domain-separated leaf hash: SHA-256(0x00 || data)."""
    return _sha256(b"\x00" + data)


def hash_node(left: bytes, right: bytes) -> bytes:
    """Domain-separated internal node hash: SHA-256(0x01 || left || right)."""
    return _sha256(b"\x01" + left + right)


def _largest_power_of_two_less_than(n: int) -> int:
    if n <= 1:
        raise ValueError("n must be > 1")
    return 1 << ((n - 1).bit_length() - 1)


class MerkleTree:
    """Append-only RFC 6962 Merkle Tree."""

    def __init__(self, leaves: list[bytes] | None = None) -> None:
        self._leaf_hashes: list[bytes] = []
        if leaves:
            for item in leaves:
                self.append(item)

    def __len__(self) -> int:
        return len(self._leaf_hashes)

    @property
    def size(self) -> int:
        return len(self._leaf_hashes)

    @staticmethod
    def verify_inclusion(
        leaf_data: bytes,
        index: int,
        tree_size: int,
        proof: list[str],
        expected_root_hex: str,
    ) -> bool:
        return verify_inclusion_proof(leaf_data, index, tree_size, proof, expected_root_hex)

    def append(self, data: bytes) -> int:
        """Append raw leaf bytes and return its 0-based index."""
        idx = len(self._leaf_hashes)
        self._leaf_hashes.append(hash_leaf(data))
        return idx

    def append_leaf_hash(self, leaf_hash: bytes) -> int:
        """Append a precomputed 32-byte leaf hash."""
        if len(leaf_hash) != 32:
            raise ValueError("Leaf hash must be 32 bytes")
        idx = len(self._leaf_hashes)
        self._leaf_hashes.append(leaf_hash)
        return idx

    def _mth(self, start: int, end: int) -> bytes:
        count = end - start
        if count == 0:
            return _sha256(b"")
        if count == 1:
            return self._leaf_hashes[start]
        k = _largest_power_of_two_less_than(count)
        return hash_node(self._mth(start, start + k), self._mth(start + k, end))

    def root(self, tree_size: int | None = None) -> bytes:
        """Return 32-byte Merkle root at given tree_size (defaults to current size)."""
        n = len(self._leaf_hashes) if tree_size is None else tree_size
        if n < 0 or n > len(self._leaf_hashes):
            raise ValueError(f"Invalid tree_size {n} for tree of length {len(self._leaf_hashes)}")
        return self._mth(0, n)

    def root_hex(self, tree_size: int | None = None) -> str:
        return self.root(tree_size).hex()

    def inclusion_proof(self, index: int, tree_size: int | None = None) -> list[str]:
        """Generate RFC 6962 inclusion (audit) proof for leaf at `index`."""
        n = len(self._leaf_hashes) if tree_size is None else tree_size
        if n <= 0 or n > len(self._leaf_hashes):
            raise ValueError("Invalid tree_size")
        if index < 0 or index >= n:
            raise IndexError(f"Leaf index {index} out of range [0, {n})")
        return [h.hex() for h in self._path(index, 0, n)]

    def _path(self, m: int, start: int, end: int) -> list[bytes]:
        count = end - start
        if count == 1:
            return []
        k = _largest_power_of_two_less_than(count)
        if m < k:
            return self._path(m, start, start + k) + [self._mth(start + k, end)]
        return self._path(m - k, start + k, end) + [self._mth(start, start + k)]

    def consistency_proof(
        self,
        first_size: int,
        second_size: int | None = None,
    ) -> list[str]:
        """Generate RFC 6962 consistency proof between `first_size` and `second_size`."""
        n = len(self._leaf_hashes) if second_size is None else second_size
        if first_size <= 0 or first_size > n or n > len(self._leaf_hashes):
            raise ValueError(f"Invalid consistency range: first={first_size}, second={n}")
        if first_size == n:
            return []
        return [h.hex() for h in self._subproof(first_size, 0, n, True)]

    def _subproof(self, m: int, start: int, end: int, complete: bool) -> list[bytes]:
        count = end - start
        if m == count:
            return [] if complete else [self._mth(start, end)]
        k = _largest_power_of_two_less_than(count)
        if m <= k:
            return self._subproof(m, start, start + k, complete) + [self._mth(start + k, end)]
        return self._subproof(m - k, start + k, end, False) + [self._mth(start, start + k)]


def verify_inclusion_proof(
    leaf_data: bytes,
    index: int,
    tree_size: int,
    proof: list[str],
    expected_root_hex: str,
) -> bool:
    """Verify an RFC 6962 inclusion proof against `expected_root_hex`."""
    if tree_size <= 0 or index < 0 or index >= tree_size:
        return False
    try:
        proof_bytes = [bytes.fromhex(p) for p in proof]
        expected_root = bytes.fromhex(expected_root_hex)
    except ValueError:
        return False

    fn = index
    sn = tree_size - 1
    r = hash_leaf(leaf_data)

    for p in proof_bytes:
        if len(p) != 32 or sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = hash_node(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_node(r, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and r == expected_root


def verify_consistency_proof(
    first_size: int,
    second_size: int,
    first_root_hex: str,
    second_root_hex: str,
    proof: list[str],
) -> bool:
    """Verify an RFC 6962 consistency proof proving append-only tree extension."""
    if first_size <= 0 or first_size > second_size:
        return False
    try:
        first_root = bytes.fromhex(first_root_hex)
        second_root = bytes.fromhex(second_root_hex)
        proof_bytes = [bytes.fromhex(p) for p in proof]
    except ValueError:
        return False

    if first_size == second_size:
        return len(proof_bytes) == 0 and first_root == second_root
    if not proof_bytes:
        return False

    node = first_size - 1
    last_node = second_size - 1
    while (node & 1) == 1:
        node >>= 1
        last_node >>= 1

    if node != 0:
        fn = proof_bytes[0]
        sn = proof_bytes[0]
        rest = proof_bytes[1:]
    else:
        fn = first_root
        sn = first_root
        rest = proof_bytes

    for p in rest:
        if len(p) != 32 or last_node == 0:
            return False
        if (node & 1) == 1 or node == last_node:
            fn = hash_node(p, fn)
            sn = hash_node(p, sn)
            while (node & 1) == 0 and node != 0:
                node >>= 1
                last_node >>= 1
        else:
            sn = hash_node(sn, p)
        node >>= 1
        last_node >>= 1

    return last_node == 0 and fn == first_root and sn == second_root
