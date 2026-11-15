"""Base64 decode layer of rule set rs-policy-v4: find encoded runs in raw bytes and decode them. Pure functions: no
I/O, no database, no logging. The decoded bytes are returned to the caller and nowhere else.

A run is a maximal stretch of base64 characters. Two alphabets exist, the standard one ``A-Za-z0-9+/`` and the
URL-safe one ``A-Za-z0-9_-``; they are never mixed within one run (a stretch that uses both is cut where the
second alphabet starts). Optional ``=`` padding ends a run. Quotes, angle brackets, commas and every other byte
end a run too, so JSON and XML string values and ``data:`` URIs need no special case: their payload is a run.
Lines of equal width joined by LF or CRLF (MIME and PEM wrapping) form one run; a padded line ends the block.

A run shorter than MIN_RUN characters (line breaks removed) is not decoded. Decoding is strict first (a length that is a
multiple of four, correct padding). A run that fails strict decoding may be glued to neighbouring alphanumerics
at its start, so the leading 0, 1, 2 and 3 characters are tried as the alignment, a partial trailing quantum is
completed or dropped, and every variant that decodes is kept. A run that decodes in no variant is ignored.

Decoded bytes are searched again, up to MAX_DEPTH levels. Content at a deeper level is not decoded: that is a
documented limitation. The decoded bytes of all segments together are bounded (``budget``); a larger total
raises RescanLimitExceeded, which the policy turns into a BLOCK. Content is never skipped silently.
"""
import base64
import binascii
from dataclasses import dataclass
import re

MIN_RUN = 32
MAX_DEPTH = 2
MIN_LINE = 16            # a wrapped line shorter than this does not start a multi-line run
BUDGET_FLOOR = 1 << 20
BUDGET_FACTOR = 4

STANDARD = "standard"
URL_SAFE = "url-safe"

# A run starts with a token of at least MIN_LINE characters (shorter tokens are neither runs nor first lines of a wrapped
# block), which keeps the loop below away from the many short tokens of ordinary text and binary data.
_TOKEN = re.compile(rb"[A-Za-z0-9+/_-]{%d,}={0,2}" % MIN_LINE)
_LINE = re.compile(rb"[A-Za-z0-9+/_-]+={0,2}")
_SEPARATE = re.compile(rb"[+/]")
_URL_ONLY = re.compile(rb"[_-]")
_NEWLINE = (b"\r\n", b"\n")


class RescanLimitExceeded(Exception):
    """The decoded bytes of one upload exceeded the budget. The caller must block, never allow."""


@dataclass(frozen=True, slots=True)
class Run:
    start: int           # in the buffer that was searched
    end: int
    text: bytes          # the encoded characters with line breaks removed
    variant: str


@dataclass(frozen=True, slots=True)
class Segment:
    index: int
    parent: int | None   # index of the segment that was searched; None for the original upload
    run: tuple[int, int]  # span of the encoded run in the searched buffer
    span: tuple[int, int]  # span in the original upload (for depth 2, that of the outermost run)
    variant: str
    shift: int
    depth: int
    encoded_length: int
    data: bytes


def budget_for(size: int) -> int:
    """Total decoded bytes allowed for an upload of ``size`` bytes. Decoding shrinks data to 3/4, and four
    alignment variants per run bound depth 1 at three times the input, so honest content stays far below this."""
    return BUDGET_FACTOR * size + BUDGET_FLOOR


def _split_alphabets(start: int, text: bytes):
    """Cut a token that uses both alphabets where the second one starts. Yields (start, text)."""
    if not (_SEPARATE.search(text) and _URL_ONLY.search(text)):
        yield start, text
        return
    begin, standard, url = 0, False, False
    for position, byte in enumerate(text):
        is_standard, is_url = byte in b"+/", byte in b"_-"
        if (is_standard and url) or (is_url and standard):
            yield start + begin, text[begin:position]
            begin, standard, url = position, False, False
        standard, url = standard or is_standard, url or is_url
    yield start + begin, text[begin:]


def _variant(text: bytes) -> str:
    return URL_SAFE if _URL_ONLY.search(text) else STANDARD


def _line_bounded(buf: bytes, start: int, end: int) -> bool:
    return (start == 0 or buf[start - 1:start] == b"\n") and (end == len(buf) or buf[end:end + 1] in (b"\n", b"\r"))


def find_runs(buf: bytes) -> list[Run]:
    """Runs of at least MIN_RUN encoded characters in ``buf``, in order, not overlapping."""
    runs: list[Run] = []
    position, size = 0, len(buf)
    while position < size:
        found = _TOKEN.search(buf, position)
        if found is None:
            break
        start, end = found.span()
        pieces = list(_split_alphabets(start, found.group()))
        if len(pieces) == 1 and len(pieces[0][1]) >= MIN_LINE and not pieces[0][1].endswith(b"=") \
                and _line_bounded(buf, start, end):
            block = _wrapped_block(buf, start, end)
            if block is not None:
                runs.append(block)
                position = block.end
                continue
        for piece_start, text in pieces:
            if len(text) >= MIN_RUN:
                runs.append(Run(piece_start, piece_start + len(text), text, _variant(text)))
        position = end
    return runs


def _wrapped_block(buf: bytes, start: int, end: int) -> Run | None:
    """Two or more consecutive full lines of one width (the last one may be shorter), joined. None if the line
    after the first one does not continue the block, so the caller treats the first line as a plain token."""
    width = end - start
    parts = [buf[start:end]]
    standard, url = bool(_SEPARATE.search(parts[0])), bool(_URL_ONLY.search(parts[0]))
    stop = end
    while True:
        newline = next((n for n in _NEWLINE if buf.startswith(n, stop)), None)
        if newline is None:
            break
        line_start = stop + len(newline)
        found = _LINE.match(buf, line_start)
        if found is None:
            break
        text = found.group()
        line_standard, line_url = bool(_SEPARATE.search(text)), bool(_URL_ONLY.search(text))
        if len(text) > width or not _line_bounded(buf, line_start, found.end())                 or (standard or line_standard) and (url or line_url):
            break
        standard, url = standard or line_standard, url or line_url
        parts.append(text)
        stop = found.end()
        if len(text) < width or text.endswith(b"="):
            break
    joined = b"".join(parts)
    if len(parts) < 2 or len(joined) < MIN_RUN:
        return None
    return Run(start, stop, joined, URL_SAFE if url else STANDARD)


def _strict(text: bytes, url: bool) -> bytes | None:
    try:
        return base64.b64decode(text, altchars=b"-_" if url else None, validate=True)
    except (binascii.Error, ValueError):
        return None


def variants(run: Run) -> list[tuple[int, bytes]]:
    """(alignment shift, decoded bytes) for every way the run decodes. Text that decodes strictly gives only
    shift 0. Otherwise the leading 0 to 3 characters are skipped in turn."""
    url = run.variant == URL_SAFE
    text = run.text
    body = text.rstrip(b"=")
    if len(text) % 4 == 0:
        whole = _strict(text, url)
        if whole is not None:
            return [(0, whole)] if whole else []
    out = []
    for shift in range(4):
        part = body[shift:]
        rest = len(part) % 4
        if rest == 1:
            part = part[:-1]          # a partial quantum of one character carries no byte
        elif rest:
            part += b"=" * (4 - rest)  # a partial quantum of two or three characters carries one or two bytes
        if not part:
            continue
        decoded = _strict(part, url)
        if decoded:
            out.append((shift, decoded))
    return out


def decode_layers(data: bytes, *, budget: int | None = None) -> list[Segment]:
    """All decoded segments of ``data`` up to MAX_DEPTH, in discovery order (a segment is followed by the
    segments found inside it). Raises RescanLimitExceeded when the decoded bytes exceed ``budget``."""
    limit = budget_for(len(data)) if budget is None else budget
    segments: list[Segment] = []
    total = 0

    def walk(buf: bytes, parent: int | None, depth: int, outer: tuple[int, int] | None):
        nonlocal total
        for run in find_runs(buf):
            span = (run.start, run.end) if outer is None else outer
            for shift, decoded in variants(run):
                total += len(decoded)
                if total > limit:
                    raise RescanLimitExceeded
                index = len(segments)
                segments.append(Segment(index, parent, (run.start, run.end), span, run.variant, shift, depth,
                                        len(run.text), decoded))
                if depth < MAX_DEPTH and len(decoded) >= MIN_RUN:
                    walk(decoded, index, depth + 1, span)

    walk(data, None, 1, None)
    return segments
