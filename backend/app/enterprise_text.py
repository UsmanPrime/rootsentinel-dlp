"""Conservative text views for the opt-in enterprise policy."""

from base64 import b32decode
from binascii import unhexlify
from codecs import BOM_UTF16_BE, BOM_UTF16_LE, getincrementaldecoder
import re
from unicodedata import normalize

from .content_views import ContentView, Inspection
from .errors import Indeterminate
from .transforms import BASE32_ALPHABET, BASE32_PAD_BITS, HEX, base32_size


_HEX = frozenset(b"0123456789ABCDEFabcdef")
_BASE32 = frozenset(BASE32_ALPHABET)
_SIGNAL = re.compile(rb"[2-7]")
_COMBINING_UTF8 = re.compile(rb"(?:\xcc[\x80-\xbf]|\xcd[\x80-\xaf])")
_SAMPLE = 128


def _wrapped(data: bytes, first_end: int) -> tuple[str, int] | None:
    if first_end < 16 or first_end > 257 or first_end >= len(data) - 1:
        return None
    crlf = data[first_end - 1] == 13
    first = data[:first_end - crlf]
    width = len(first)
    if not 16 <= width <= 256:
        return None
    hex_claim = all(value in _HEX for value in first)
    base32_claim = all(value in _BASE32 for value in first) and (
        _SIGNAL.search(first) is not None or b"=" in data[-9:])
    if not hex_claim and not base32_claim:
        return None

    size = padding = last_symbol = 0
    lower = upper = False
    start = 0
    while start < len(data):
        end = data.find(b"\n", start)
        terminal = end == -1 or end == len(data) - 1
        stop = len(data) if end == -1 else end
        if end != -1 and (stop > start and data[stop - 1] == 13) != crlf:
            raise Indeterminate("INSPECTION_MALFORMED")
        if end != -1 and crlf:
            stop -= 1
        length = stop - start
        if not (0 < length <= width if terminal else length == width):
            raise Indeterminate("INSPECTION_MALFORMED")
        for index in range(start, stop):
            value = data[index]
            hex_claim = hex_claim and value in _HEX
            lower |= 97 <= value <= 102
            upper |= 65 <= value <= 70
            if value == 61:
                padding += 1
            else:
                base32_claim = base32_claim and padding == 0 and value in _BASE32
                last_symbol = value
            size += 1
        if terminal:
            break
        start = end + 1

    hex_size = size // 2 if hex_claim and size % 2 == 0 and not (lower and upper) else 0
    unused = BASE32_PAD_BITS.get(padding)
    base32_valid = (base32_claim and unused is not None and size % 8 == 0 and last_symbol in _BASE32
                    and not BASE32_ALPHABET.index(last_symbol) & ((1 << unused) - 1))
    base32_bytes = (size - padding) * 5 // 8 if base32_valid else 0
    if hex_size and base32_bytes:
        raise Indeterminate("INSPECTION_INCOMPLETE")
    if not hex_size and not base32_bytes:
        raise Indeterminate("INSPECTION_MALFORMED")
    return ("wrapped-hex", hex_size) if hex_size else ("wrapped-base32", base32_bytes)


def _encoding(data: bytes) -> str | None:
    if data.startswith(BOM_UTF16_LE):
        return "utf16-le"
    if data.startswith(BOM_UTF16_BE):
        return "utf16-be"
    sample = data[:_SAMPLE]
    even, odd = sample[::2], sample[1::2]
    if len(odd) < 16:
        return None
    for significant, blank, endian in ((even, odd, "le"), (odd, even, "be")):
        printable = sum(32 <= value <= 126 or value in (9, 10, 13) for value in significant)
        if blank.count(0) * 5 >= len(blank) * 4 and printable * 5 >= len(significant) * 4 \
                and significant.count(0) * 20 <= len(significant):
            return f"utf16-bomless-{endian}"
    return None


def _valid_utf8(data: bytes) -> bool:
    decoder = getincrementaldecoder("utf-8")("strict")
    try:
        for offset in range(0, len(data), 4096):
            decoder.decode(data[offset:offset + 4096], final=False)
        decoder.decode(b"", final=True)
    except UnicodeDecodeError:
        return False
    return True


def derive_text(inspection: Inspection, parent: ContentView) -> ContentView | None:
    data = parent.data
    inspection.charge(work=4 * len(data))
    encoding = _encoding(data)
    if encoding is not None:
        offset = 0 if "bomless" in encoding else 2
        length = len(data) - offset
        if length % 2:
            raise Indeterminate("INSPECTION_MALFORMED")

        def utf8(_limit):
            try:
                return memoryview(data)[offset:].tobytes().decode(f"utf-16-{encoding[-2:]}").encode()
            except UnicodeError:
                raise Indeterminate("INSPECTION_MALFORMED") from None

        return inspection.derive(parent, f"rs-{encoding}-v1", 0, length // 2 * 3, utf8, exact_size=False)

    first_end = data.find(b"\n")
    wrapped = _wrapped(data, first_end) if first_end != -1 else None
    if wrapped is not None:
        name, size = wrapped
        decode = unhexlify if name == "wrapped-hex" else b32decode
        return inspection.derive(parent, f"rs-{name}-v1", 0, size,
                                 lambda _: decode(data.translate(None, b"\r\n")))
    if len(data) >= 40 and first_end == -1:
        hex_size = len(data) // 2 if len(data) >= 48 and len(data) % 2 == 0 and HEX.fullmatch(data) else 0
        b32_size = base32_size(data)
        if bool(hex_size) != bool(b32_size):
            name, size, decode = ("hex", hex_size, unhexlify) if hex_size else ("base32", b32_size, b32decode)
            return inspection.derive(parent, f"rs-{name}-v1", 0, size, lambda _: decode(data))

    pairs = data.count(b"\r\n")
    if pairs and _valid_utf8(data):
        return inspection.derive(parent, "rs-crlf-to-lf-v1", 0, len(data) - pairs,
                                 lambda _: data.replace(b"\r\n", b"\n"))
    # Restrict the NFC trigger to the supported combining-diacritic range. A no-op NFC view is discarded by traversal.
    if _COMBINING_UTF8.search(data) and _valid_utf8(data):
        return inspection.derive(parent, "rs-nfc-v1", 0, len(data) * 4,
                                 lambda _: normalize("NFC", data.decode()).encode(), exact_size=False)
    return None
