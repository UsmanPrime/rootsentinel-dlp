"""The recent end of an RFC 9162 log, rebuilt from its frontier.

The frontier of a log of n leaves is the hash of each complete subtree in the binary decomposition of n, largest
first. It is enough to append leaves, to compute the root, and to build consistency and inclusion proofs for every
size from n on. The root and proof algorithms are inherited unchanged from ``MerkleLog``.
"""
import re

from .transparency import MerkleLog, node_hash


class LogTail(MerkleLog):
    def __init__(self, size: int = 0, frontier: str = ""):
        if (type(size) is not int or size < 0 or type(frontier) is not str
                or not re.fullmatch(r"[0-9a-f]*", frontier) or len(frontier) != 64 * size.bit_count()):
            raise ValueError("Invalid log frontier")
        self._size, self._nodes, start = size, {}, 0
        peaks = iter(bytes.fromhex(frontier)[at:at + 32] for at in range(0, len(frontier) // 2, 32))
        for level in reversed(range(size.bit_length())):
            if size >> level & 1:
                self._nodes[level, start >> level] = next(peaks)
                start += 1 << level

    @property
    def size(self) -> int:
        return self._size

    def frontier(self) -> str:
        found, start = [], 0
        for level in reversed(range(self._size.bit_length())):
            if self._size >> level & 1:
                found.append(self._nodes[level, start >> level])
                start += 1 << level
        return b"".join(found).hex()

    def append(self, hashed: bytes) -> int:
        if type(hashed) is not bytes or len(hashed) != 32:
            raise ValueError("A leaf hash is 32 bytes")
        level, index = 0, self._size
        self._nodes[level, index] = hashed
        while index & 1:
            hashed = node_hash(self._nodes[level, index - 1], hashed)
            level, index = level + 1, index >> 1
            self._nodes[level, index] = hashed
        self._size += 1
        return self._size - 1

    def truncate(self, size: int):
        raise ValueError("A log tail cannot be truncated")

    def leaf(self, index: int) -> bytes:
        return self._range(index, index + 1)

    def _range(self, start: int, end: int) -> bytes:
        width = end - start
        if width & (width - 1) == 0:
            try:
                return self._nodes[width.bit_length() - 1, start // width]
            except KeyError:
                raise ValueError("That part of the log was not loaded") from None
        return super()._range(start, end)
