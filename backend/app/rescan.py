"""Base64 decode layer of rule set rs-policy-v4: find encoded runs in raw bytes and decode them. Pure functions: no
I/O, no database, no logging. The decoded bytes are returned to the caller and nowhere else.

A run is a maximal stretch of base64 characters. Two alphabets exist, the standard one ``A-Za-z0-9+/`` and the
URL-safe one ``A-Za-z0-9_-``; they are never mixed within one run (a stretch that uses both is cut where the
second alphabet starts). Optional ``=`` padding ends a run. Quotes, angle brackets, commas and every other byte
end a run too, so JSON and XML string values and ``data:`` URIs need no special case: their payload is a run.
Lines of equal width joined by LF or CRLF (MIME and PEM wrapping) form one run; a padded line ends the block.

Escapes. Text that travels inside JSON or source code often carries base64 with escape sequences: ``\\/`` and
``\\u002F`` for ``/``, ``\\u002B`` for ``+`` (System.Text.Json escapes it) and ``\\u003D`` for ``=``. A backslash is
not part of any base64 alphabet, so these sequences cannot join two unrelated runs: they are accepted anywhere,
counted as the one character they stand for, and normalised before decoding. The literal two-character sequences
``\\n`` and ``\\r`` (and ``\\r\\n``) are line breaks for the wrapped-block rule, so PEM or MIME text inside a JSON
string forms one run. A block that uses a literal line break may also start after an opening quote and end at a
closing quote (a JSON string value); a block of real line breaks keeps the stricter rule. The span of a run is always
in the original bytes and covers the escaped text. The normalised text exists only inside this module's call and is
never logged or returned; callers receive the decoded bytes.

A run shorter than MIN_RUN characters (line breaks removed) is not decoded. A padded run is decoded strictly first (a
length that is a multiple of four, correct padding). A run may be glued to neighbouring alphanumerics at its
start, so the leading 0, 1, 2 and 3 characters are tried as the alignment, a partial trailing quantum is completed or
dropped, and every variant that decodes is kept. A padded run tries the alignments only when strict decoding fails.
A run without padding always tries all four: a glue prefix can make the whole length a multiple of four, which would
decode strictly at the wrong alignment. A run that decodes in no variant is ignored.

What remains: a glue prefix of four or more characters on a padded run leaves garbage bytes in front of the decoded
content (the padding fixes the end, not the start). Exact matches then fail, and the content-defined chunks
resynchronise after the garbage, so the file is still found when it is large enough for them to cut.

Decoded bytes are searched again, up to MAX_DEPTH levels. Content at a deeper level is not decoded: that is a
documented limitation. The decoded bytes of all segments together are bounded (``budget``); a larger total
raises RescanLimitExceeded, which the policy turns into a BLOCK. Content is never skipped silently.

Nothing in this module reads the registry, the database, a session or any setting: the functions take bytes and
return values, so a caller may run them before it takes any lock.
"""
import base64
from bisect import bisect_left
import binascii
from dataclasses import dataclass
import re

MIN_RUN = 32
MAX_DEPTH = 2
MIN_LINE = 16            # a wrapped line shorter than this does not start a multi-line run
BUDGET_FLOOR = 1 << 20
# Decoding shrinks data to 3/4 and an unpadded run keeps four alignment variants, so depth 1 is bounded at three times
# the input; a benign double-encoded file adds another 2.25 times at depth 2. Six times covers that with margin.
BUDGET_FACTOR = 6

STANDARD = "standard"
URL_SAFE = "url-safe"

# A character of a run is a base64 character or an escape sequence that stands for one. A run starts with a token of
# at least MIN_LINE characters (shorter tokens are neither runs nor first lines of a wrapped block), which keeps the
# loop below away from the many short tokens of ordinary text and binary data. A token may not start with "n" or "r"
# right after a backslash: that is the end of a literal \n or \r line break, not the first letter of a line.
_CHAR = rb"(?:[A-Za-z0-9+/_-]|\\/|\\u002[FfBb])"
_PAD = rb"(?:=|\\u003[Dd])"
# A plain run, an escaped alphabet character and padding have disjoint syntax.
# Consume the required prefix first, then consume ASCII stretches without retaining
# a regex backtracking entry per byte of a long base64 token.
_TAIL = rb"(?:[A-Za-z0-9+/_-]++|\\/|\\u002[FfBb])*+"
_TOKEN = re.compile(rb"(?!(?<=\\)[nr])%s{%d}%s%s{0,2}" % (_CHAR, MIN_LINE, _TAIL, _PAD))
_LINE = re.compile(rb"%s%s%s{0,2}" % (_CHAR, _TAIL, _PAD))
_ESCAPE = re.compile(rb"\\/|\\u002[FfBb]|\\u003[Dd]")
_UNESCAPED = {b"\\/": b"/", b"\\u002f": b"/", b"\\u002b": b"+", b"\\u003d": b"="}
_SEPARATE = re.compile(rb"[+/]")
_URL_ONLY = re.compile(rb"[_-]")
_NEWLINE = (b"\r\n", b"\n")
_LITERAL_NEWLINE = (b"\\r\\n", b"\\n", b"\\r")
_QUOTES = (b'"', b"'")


class RescanLimitExceeded(Exception):
    """The decoded bytes of one upload exceeded the budget. The caller must block, never allow."""


@dataclass(frozen=True, slots=True)
class Run:
    start: int           # in the buffer that was searched, covering any escape sequences
    end: int
    text: bytes          # the encoded characters, escapes normalised and line breaks removed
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
    """Total decoded bytes allowed for an upload of ``size`` bytes (see BUDGET_FACTOR)."""
    return BUDGET_FACTOR * size + BUDGET_FLOOR


def _normalise(raw: bytes) -> bytes:
    """The token with every escape sequence replaced by the character it stands for (the same object if none)."""
    if b"\\" not in raw:
        return raw
    return _ESCAPE.sub(lambda found: _UNESCAPED[found.group().lower()], raw)


class _Offsets:
    """Maps an index in a normalised token back to the offset in the original bytes. Only built for a token that
    contains an escape sequence; it holds one entry per escape, not per character."""
    __slots__ = ("end", "start", "normal", "extra", "size")

    def __init__(self, start: int, raw: bytes):
        self.start, self.end = start, start + len(raw)
        self.normal: list[int] = []     # normalised index of each escape's character
        self.extra: list[int] = []      # bytes the escapes up to and including that one add
        removed = 0
        for found in _ESCAPE.finditer(raw):
            self.normal.append(found.start() - removed)
            removed += len(found.group()) - 1
            self.extra.append(removed)
        self.size = len(raw) - removed

    def at(self, index: int) -> int:
        """Original offset where normalised character ``index`` starts; the token's end for ``index == size``."""
        if index >= self.size:
            return self.end
        before = bisect_left(self.normal, index)
        return self.start + index + (self.extra[before - 1] if before else 0)


def _split_alphabets(text: bytes):
    """Cut a token that uses both alphabets where the second one starts. Yields (begin, finish) indexes into text."""
    if not (_SEPARATE.search(text) and _URL_ONLY.search(text)):
        yield 0, len(text)
        return
    begin, standard, url = 0, False, False
    for position, byte in enumerate(text):
        is_standard, is_url = byte in b"+/", byte in b"_-"
        if (is_standard and url) or (is_url and standard):
            yield begin, position
            begin, standard, url = position, False, False
        standard, url = standard or is_standard, url or is_url
    yield begin, len(text)


def _variant(text: bytes) -> str:
    return URL_SAFE if _URL_ONLY.search(text) else STANDARD


def _after_break(buf: bytes, start: int) -> bool:
    """The text before ``start`` ends with a line break: a real LF or a literal \\n or \\r."""
    return start == 0 or buf[start - 1:start] == b"\n" or buf[max(0, start - 2):start] in (b"\\n", b"\\r")


def _before_break(buf: bytes, end: int) -> bool:
    """The text from ``end`` begins with a line break: a real LF or CR, a literal \\n or \\r, or the end of the buffer."""
    return end == len(buf) or buf[end:end + 1] in (b"\n", b"\r") or buf[end:end + 2] in (b"\\n", b"\\r")


def find_runs(buf: bytes) -> list[Run]:
    """Runs of at least MIN_RUN encoded characters in ``buf``, in order, not overlapping."""
    runs: list[Run] = []
    position, size = 0, len(buf)
    while position < size:
        found = _TOKEN.search(buf, position)
        if found is None:
            break
        start, end = found.span()
        raw = found.group()
        text = _normalise(raw)
        offsets = _Offsets(start, raw) if text is not raw else None
        pieces = list(_split_alphabets(text))
        if len(pieces) == 1 and not text.endswith(b"="):
            block = _wrapped_block(buf, start, end, text)
            if block is not None:
                runs.append(block)
                position = block.end
                continue
        for begin, finish in pieces:
            if finish - begin >= MIN_RUN:
                piece = text[begin:finish]
                first, last = (start + begin, start + finish) if offsets is None else (offsets.at(begin), offsets.at(finish))
                runs.append(Run(first, last, piece, _variant(piece)))
        position = end
    return runs


def _wrapped_block(buf: bytes, start: int, end: int, first: bytes) -> Run | None:
    """Two or more consecutive full lines of one width (the last one may be shorter), joined. None if the line
    after the first one does not continue the block, so the caller treats the first line as a plain token.
    A line break is a real LF or CRLF or a literal \\n, \\r or \\r\\n. The first line starts after a line break, and
    a line ends before one; in a block that uses a literal break a quote also bounds the first line's start and the
    last line's end."""
    width = len(first)
    parts = [first]
    standard, url = bool(_SEPARATE.search(first)), bool(_URL_ONLY.search(first))
    stop = end
    literal = False
    while True:
        newline = next((n for n in _NEWLINE if buf.startswith(n, stop)), None)
        is_literal = False
        if newline is None:
            newline = next((n for n in _LITERAL_NEWLINE if buf.startswith(n, stop)), None)
            if newline is None:
                break
            is_literal = True
        line_start = stop + len(newline)
        found = _LINE.match(buf, line_start)
        if found is None:
            break
        text = _normalise(found.group())
        line_standard, line_url = bool(_SEPARATE.search(text)), bool(_URL_ONLY.search(text))
        quoted = (literal or is_literal) and buf[found.end():found.end() + 1] in _QUOTES
        if len(text) > width or not (_before_break(buf, found.end()) or quoted) \
                or (standard or line_standard) and (url or line_url):
            break
        literal = literal or is_literal
        standard, url = standard or line_standard, url or line_url
        parts.append(text)
        stop = found.end()
        if len(text) < width or text.endswith(b"="):
            break
    joined = b"".join(parts)
    if len(parts) < 2 or len(joined) < MIN_RUN:
        return None
    if not (_after_break(buf, start) or (literal and buf[start - 1:start] in _QUOTES)):
        return None
    return Run(start, stop, joined, URL_SAFE if url else STANDARD)


def _strict(text: bytes, url: bool) -> bytes | None:
    try:
        return base64.b64decode(text, altchars=b"-_" if url else None, validate=True)
    except (binascii.Error, ValueError):
        return None


def variants(run: Run) -> list[tuple[int, bytes]]:
    """(alignment shift, decoded bytes) for every way the run decodes. A padded run that decodes strictly gives only
    shift 0. Every other run skips the leading 0 to 3 characters in turn, so an unpadded run gives up to four."""
    url = run.variant == URL_SAFE
    text = run.text
    body = text.rstrip(b"=")
    if len(body) != len(text) and len(text) % 4 == 0:
        whole = _strict(text, url)
        if whole is not None:
            return [(0, whole)] if whole else []
    out, seen = [], set()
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
        if decoded and decoded not in seen:
            seen.add(decoded)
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
