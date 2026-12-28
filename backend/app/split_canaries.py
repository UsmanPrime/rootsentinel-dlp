"""A canary token (see ``canaries``) that is cut by one separator: a space, a tab, or one line break."""

import re

from .canaries import TOKEN_BODY, TOKEN_PREFIX


_SEPARATOR = rb"(?:[ \t\n]|\r\n)"
_PREFIX = TOKEN_PREFIX.encode()
# The prefix, whole or cut at one of its places. A cut directly after it is the first place of the body.
MARKER = re.compile(b"|".join(_PREFIX[:cut] + (_SEPARATOR if cut < len(_PREFIX) else b"") + _PREFIX[cut:]
                              for cut in range(len(_PREFIX), 0, -1)))
_BODY = re.compile(rb"[A-Z2-7]{%d}" % TOKEN_BODY)
_CUT_BODY = re.compile(rb"([A-Z2-7]{0,%d}+)%s([A-Z2-7]{1,%d}+)" % (TOKEN_BODY - 1, _SEPARATOR, TOKEN_BODY))


def holds_marker(data: bytes) -> bool:
    """False when no token, cut or not, can start in ``data``."""
    return MARKER.search(data) is not None


def find(data: bytes):
    """Yields ``(token, span)`` for each run of characters that is a token with one separator in it. Every search from a
    marker reads at most the length of a token, so the time grows with the size of the content only."""
    for marker in MARKER.finditer(data):
        start, end = marker.span()
        if end - start > len(_PREFIX):
            body = _BODY.match(data, end)
            if body is not None:
                yield _PREFIX + body.group(), (start, body.end())
            continue
        parts = _CUT_BODY.match(data, end)
        if parts is None:
            continue
        missing = TOKEN_BODY - len(parts[1])
        if len(parts[2]) >= missing:
            yield _PREFIX + parts[1] + parts[2][:missing], (start, parts.start(2) + missing)
