"""Versioned byte winnowing. Selection ranks never enter the registry."""
from collections import deque
from dataclasses import dataclass
from hashlib import sha256

from .errors import Indeterminate

PROFILE_ID = "rs-winnowing-v1"
GRAM = 128
WINDOW = 256
BASE = 257
MASK = (1 << 64) - 1
LEADING = pow(BASE, GRAM, MASK + 1)
REMOVE = tuple(((byte + 1) * LEADING) & MASK for byte in range(256))
MAX_BYTES = 6 << 20
MAX_KEYS = 65_536
MAX_SPANS = 65_536
MAX_ROWS = 65_536
MAX_VERSIONS = 256
MAX_VERSION_KEYS = 32_768
MAX_REGISTRY_KEYS = 500_000


@dataclass(slots=True)
class Budget:
    size: int = 0
    spans: int = 0
    keys: set[str] | None = None

    def buffer(self, size):
        self.size += size
        if self.size > MAX_BYTES:
            raise Indeterminate("WINNOWING_LIMIT")

    def span(self):
        self.spans += 1
        if self.spans > MAX_SPANS:
            raise Indeterminate("WINNOWING_LIMIT")

    def key(self, digest):
        if self.keys is None:
            self.keys = set()
        self.keys.add(digest)
        if len(self.keys) > MAX_KEYS:
            raise Indeterminate("WINNOWING_LIMIT")


@dataclass(frozen=True, slots=True)
class Fingerprints:
    size: int
    count: int
    spans: dict[str, list[tuple[int, int]]]


def ranks(data):
    rank = 0
    for byte in data[:GRAM]:
        rank = (rank * BASE + byte + 1) & MASK
    yield rank
    for first, last in zip(data, memoryview(data)[GRAM:]):
        rank = (rank * BASE + last + 1 - REMOVE[first]) & MASK
        yield rank


def select_positions(values, width):
    minima = deque()
    previous = -1
    for offset, rank in enumerate(values):
        if minima and minima[0][0] <= offset - width:
            minima.popleft()
        while minima and minima[-1][1] >= rank:
            minima.pop()
        minima.append((offset, rank))
        if offset >= width - 1 and minima[0][0] != previous:
            previous = minima[0][0]
            yield previous


def selected_fingerprints(data: bytes):
    if len(data) < GRAM:
        return
    width = min(WINDOW, len(data) - GRAM + 1)
    previous_gram = None
    for offset in select_positions(ranks(data), width):
        gram = data[offset:offset + GRAM]
        if gram != previous_gram:
            digest = sha256(gram).hexdigest()
            previous_gram = gram
        yield offset, digest


def fingerprint(data: bytes, budget: Budget | None = None) -> Fingerprints:
    size = len(data)
    if size < GRAM:
        return Fingerprints(size, 0, {})
    budget = Budget() if budget is None else budget
    budget.buffer(size)  # Also bounds selected positions, including all-tie input.
    spans: dict[str, list[tuple[int, int]]] = {}
    count = 0
    for offset, digest in selected_fingerprints(data):
        count += 1
        end = offset + GRAM
        hits = spans.get(digest)
        if hits is None:
            budget.key(digest)
            hits = spans[digest] = []
        if hits and offset <= hits[-1][1]:
            hits[-1] = (hits[-1][0], end)
        else:
            budget.span()
            hits.append((offset, end))
    return Fingerprints(size, count, spans)
