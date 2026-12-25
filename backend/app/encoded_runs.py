"""Hexadecimal and Base32 values that stand inside other text, for example after a label.

``enterprise_text`` decodes content that is an encoding as a whole. Here each value of at least 24 decoded bytes is
decoded where it stands, on one line or on several. Ordinary files are full of such values: hashes, identifiers, keys.
So nothing in this module refuses anything, and the caller only compares the results with the registry.
"""

from binascii import unhexlify
import re

from .canaries import TOKEN_PREFIX
from .transforms import BASE32_ALPHABET, MIN_DECODED_BYTES


MARKER = TOKEN_PREFIX.encode()
MIN_HEX = 2 * MIN_DECODED_BYTES
MIN_BASE32 = -(-8 * MIN_DECODED_BYTES // 5)


def _block(symbols: bytes, padding: bytes = b"") -> re.Pattern:
    """A run of 16 symbols or more, and the lines after it that hold nothing else at their start."""
    return re.compile(rb"(?<![%s])[%s]{16,}+(?:\r?\n[%s]++(?![0-9A-Za-z]))*+%s" % (symbols, symbols, symbols, padding))


_PATTERNS = (("hex", MIN_HEX, _block(rb"0-9A-Fa-f")), ("base32", MIN_BASE32, _block(rb"A-Z2-7")),
             ("base32", MIN_BASE32, _block(rb"a-z2-7")))
_VALUES = b"0123456789abcdefghijklmnopqrstuv"
_DIGITS = bytes.maketrans(BASE32_ALPHABET + BASE32_ALPHABET[:26].lower(), _VALUES + _VALUES[:26])


def _hex(symbols: bytes, first_only: bool):
    odd = len(symbols) % 2
    for shift in range(1 if first_only and not odd else 2):
        part = symbols[shift:]
        decoded = unhexlify(part[:len(part) & ~1])
        if not shift or odd or MARKER in decoded:
            yield decoded


def _base32(symbols: bytes, first_only: bool):
    value = int(symbols.translate(_DIGITS), 32)  # linear, because 32 is a power of two
    for shift in range(1 if first_only else 8):
        size, unused = divmod(5 * (len(symbols) - shift), 8)
        decoded = ((value >> unused) & ((1 << 8 * size) - 1)).to_bytes(size, "big")
        if not shift or MARKER in decoded:
            yield decoded


def encoded_runs(data: bytes):
    """Yields ``(encoding, span, decoded)``. A letter or digit in front of a value can move its start, so every start is
    tried for a canary. The first one counts for all other content. Lines that belong together are decoded as one value
    and also one by one, because a list of values looks the same."""
    for name, minimum, pattern in _PATTERNS:
        decode = _hex if name == "hex" else _base32
        for match in pattern.finditer(data):
            block = match.group()
            symbols = block.translate(None, b"\r\n")
            if len(symbols) < minimum:
                continue
            for decoded in decode(symbols, False):
                yield name, match.span(), decoded
            if len(symbols) == len(block):
                continue
            offset = match.start()
            for line in block.split(b"\n"):
                value = line.rstrip(b"\r")
                if len(value) >= minimum:
                    for decoded in decode(value, True):
                        yield name, (offset, offset + len(value)), decoded
                offset += len(line) + 1


def has_runs(data: bytes) -> bool:
    return any(len(match.group()) >= minimum for _, minimum, pattern in _PATTERNS for match in pattern.finditer(data))
