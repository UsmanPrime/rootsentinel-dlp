"""Conservative text views for the opt-in enterprise policy."""

from base64 import b32decode
from binascii import unhexlify
from codecs import BOM_UTF8, BOM_UTF16_BE, BOM_UTF16_LE, getincrementaldecoder
import re
from unicodedata import normalize

from .content_views import ContentView, Inspection
from .errors import Indeterminate
from .transforms import BASE32_ALPHABET, BASE32_PAD_BITS, HEX, MIN_DECODED_BYTES


_HEX_TEXT = re.compile(rb"[0-9A-Fa-f\r\n]+")
_BASE32_TEXT = re.compile(rb"[A-Z2-7\r\n]++[=\r\n]*+")
_LOWER_BASE32_TEXT = re.compile(rb"[a-z2-7\r\n]++[=\r\n]*+")
_SYMBOLS = re.compile(rb"[0-9A-Za-z]++[=]*+[ \t]*+(?:[\r\n]|\Z)")
_BLANKS = b" \t\r\n\x0b\x0c"
_LINE_BLANKS = re.compile(rb"(?<![ \t])[ \t]++(?=\r?\n)|(?<=\n)[ \t]++")
_HEX_LINE = re.compile(rb"[0-9A-Fa-f]+")
_BASE32_LINE = re.compile(rb"[A-Z2-7]+")
_BASE32_BODY = re.compile(rb"[A-Z2-7]+={0,6}")
_SIGNAL = re.compile(rb"[2-7]")
_LETTER = re.compile(rb"[A-Za-z]")
_HEX_RUN = re.compile(rb"[0-9A-Fa-f]{16,}+")
_BASE32_RUN = re.compile(rb"[A-Z2-7=]{16,}+")
_PADDED_LINE = re.compile(rb"[A-Z2-7=]+")
_USUAL_WIDTH = range(16, 257)  # the line lengths of ordinary tools
_MIN_HEX, _MIN_BASE32 = 2 * MIN_DECODED_BYTES, 40
_SHORT_VALUE = 128  # Base32 of up to 80 bytes
_ONE_HASH = 64  # the characters of a SHA-256 value
_COMBINING_UTF8 = re.compile(rb"(?:\xcc[\x80-\xbf]|\xcd[\x80-\xaf])")
_SAMPLE = 128


def _consistent(body: bytes, width: int, crlf: bool, breaks: int) -> bool:
    """Every line has ``width`` characters, except that the last one may be shorter."""
    step = width + 1 + crlf
    if crlf:
        return body.count(b"\r") == breaks and body[width::step] == b"\r" * breaks and body[width + 1::step] == b"\n" * breaks
    return b"\r" not in body and body[width::step] == b"\n" * breaks


def _base32_bytes(symbols: bytes) -> int:
    """The decoded size. A short value is accepted without its padding as well, because it is often written that way."""
    if _BASE32_BODY.fullmatch(symbols) is None:
        return 0
    text = symbols.rstrip(b"=")
    padding = -len(text) % 8
    if len(symbols) - len(text) != padding and (len(symbols) != len(text) or len(text) > _SHORT_VALUE):
        return 0
    unused = BASE32_PAD_BITS.get(padding)
    if unused is None or BASE32_ALPHABET.index(text[-1]) & ((1 << unused) - 1):
        return 0
    return len(text) * 5 // 8


def _claims(body: bytes, line: re.Pattern, width: int) -> bool:
    """Most of the content is encoded, or most lines look like the first one. One hash or number above text claims nothing."""
    runs = _HEX_RUN if line is _HEX_LINE else _BASE32_RUN
    encoded = sum(map(len, runs.findall(body)))
    if encoded > _ONE_HASH and encoded * 2 > len(body) - body.count(b"\n") - body.count(b"\r"):
        return True
    lines = [part for part in body.split(b"\n") if part.strip()]
    same = sum(len(part.rstrip(b"\r")) == width and line.fullmatch(part.rstrip(b"\r")) is not None for part in lines)
    return same * 2 > len(lines)


def _encoded(data: bytes) -> tuple[str, int, bytes] | None:
    """Recognise content that is hex or Base32 as a whole: on one line, or in lines of one length. A UTF-8 byte order mark
    and blanks around the content or around a line do not matter. Hex in lines of a usual length may change that length, as
    a list of hashes does. Returns the name of the view, the decoded size and the symbols.

    Content that can only be a damaged or ambiguous encoding is refused. Short lines are different: a column of numbers,
    codes or short identifiers uses the same characters, so it is decoded when that is possible and is otherwise text."""
    body = data.removeprefix(BOM_UTF8).strip(_BLANKS)
    if _SYMBOLS.match(body) is None:
        return None  # most content ends here, before any work on its lines
    if b" " in body or b"\t" in body:
        body = _LINE_BLANKS.sub(b"", body)
    if _LETTER.search(body) is not None and _LOWER_BASE32_TEXT.fullmatch(body) is not None and _HEX_TEXT.fullmatch(body) is None:
        body = body.upper()
    first_end = body.find(b"\n")
    wrapped = first_end != -1
    crlf = wrapped and body[first_end - 1:first_end] == b"\r"
    first = body[:first_end - crlf] if wrapped else body
    width = len(first)
    if not width:
        return None
    # A usual first line that is an encoding claims the whole content.
    claimed = wrapped and width in _USUAL_WIDTH and (
        _HEX_LINE.fullmatch(first) is not None
        or (_BASE32_LINE.fullmatch(first) is not None and (_SIGNAL.search(first) is not None or b"=" in body[-8:])))
    whole_hex, whole_base32 = _HEX_TEXT.fullmatch(body) is not None, _BASE32_TEXT.fullmatch(body) is not None
    if not whole_hex and not whole_base32:
        if claimed and _claims(body, _HEX_LINE if _HEX_LINE.fullmatch(first) else _PADDED_LINE, width):
            raise Indeterminate("INSPECTION_MALFORMED")
        return None
    symbols = body.translate(None, b"\r\n")
    if not claimed and len(symbols) < _MIN_BASE32:
        return None
    letters = _LETTER.search(symbols) is not None
    base32_signal = _SIGNAL.search(symbols) is not None or symbols.endswith(b"=")
    consistent = not wrapped and b"\r" not in body or wrapped and _consistent(body, width, crlf, body.count(b"\n"))
    hex_size = base32_size = 0
    if consistent:
        if whole_hex and len(symbols) % 2 == 0 and HEX.fullmatch(symbols) and (claimed or len(symbols) >= _MIN_HEX):
            hex_size = len(symbols) // 2
        # Digits alone are a number list, and on wrapped lines letters alone are words.
        if whole_base32 and (claimed or not wrapped or (letters and base32_signal)):
            base32_size = _base32_bytes(symbols)
            if (not claimed and base32_size < MIN_DECODED_BYTES) or (hex_size and len(symbols) % 8):
                base32_size = 0  # hexadecimal is never taken for Base32 that lacks its padding
    elif claimed and whole_hex and len(symbols) % 2 == 0 and HEX.fullmatch(symbols):
        hex_size, base32_size = len(symbols) // 2, 0 if len(symbols) % 8 else _base32_bytes(symbols)
    if hex_size and base32_size:
        raise Indeterminate("INSPECTION_INCOMPLETE")
    if hex_size or base32_size:
        name = "wrapped-" if wrapped else ""
        if hex_size:
            return name + "hex", hex_size, symbols
        return name + "base32", base32_size, symbols + b"=" * (-len(symbols) % 8)
    damaged_hex = whole_hex and letters and len(symbols) >= _MIN_HEX and re.search(rb"[0-9]", symbols) is not None
    damaged_base32 = (whole_base32 and letters and base32_signal and len(symbols) - len(symbols.rstrip(b"=")) <= 8
                      and len(symbols.rstrip(b"=")) >= _MIN_BASE32 - 6)
    if claimed and first.isdigit() and len(symbols) < _MIN_HEX:  # a long number above a short word
        claimed = _claims(body, _HEX_LINE, width)
    if claimed or ((not wrapped or width > _USUAL_WIDTH[-1]) and (damaged_hex or damaged_base32)):
        raise Indeterminate("INSPECTION_MALFORMED")
    return None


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

    encoded = _encoded(data)
    if encoded is not None:
        name, size, symbols = encoded
        decode = unhexlify if name.endswith("hex") else b32decode
        return inspection.derive(parent, f"rs-{name}-v1", 0, size, lambda _: decode(symbols))

    pairs = data.count(b"\r\n")
    if pairs and _valid_utf8(data):
        return inspection.derive(parent, "rs-crlf-to-lf-v1", 0, len(data) - pairs,
                                 lambda _: data.replace(b"\r\n", b"\n"))
    # Restrict the NFC trigger to the supported combining-diacritic range. A no-op NFC view is discarded by traversal.
    if _COMBINING_UTF8.search(data) and _valid_utf8(data):
        return inspection.derive(parent, "rs-nfc-v1", 0, len(data) * 4,
                                 lambda _: normalize("NFC", data.decode()).encode(), exact_size=False)
    return None
