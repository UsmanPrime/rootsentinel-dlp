"""The text of a printed page in the form that it had before printing.

A PDF stores positions, not paragraphs. The reader returns one line for each printed line, often with a space at its end,
a long paragraph becomes several lines, and some programs leave out blank lines. The forms below are searched like any
other view, next to the reader's own text:

* ``lines``: the printed lines without blanks at their ends. This is the original when its lines fitted the page.
* ``paragraphs``: lines that were wrapped are joined again. A break counts as wrapped when the first word of the next line
  had no room. A hyphen at the end of a line is removed when it only divided the word there. The rest of the text shows how
  the word is written. Otherwise the number of such hyphens decides: a program that divides words does it often.
* The same two with a blank line between paragraphs, when the printed text has hardly any.

Every step reads the text once, so the time grows with its size only.
"""

import re


_LINE_END = re.compile(rb"(?<![ \t\r\x0b\x0c])[ \t\r\x0b\x0c]++(?=\n|\Z)")
_WORD = re.compile(r"[^\W\d_]+(?:-[^\W\d_]+)*")
_BROKEN = re.compile(r"(?<![^\W\d_])([^\W\d_]{1,64})-\Z")
_REST = re.compile(r"[^\W\d_]{1,64}")
# Rough widths of a proportional font in thousandths of its size. Only the comparison of lines matters.
_NARROW, _MIDDLE, _CAPITAL, _WIDE = 270, 500, 640, 780
_WIDTHS = {ord(char): _NARROW for char in " .,:;'!|()[]/ijltfrI-"} | {ord(char): _WIDE for char in "mwMWOQGD@%"}
_WIDTHS |= {code: _CAPITAL for code in range(65, 91) if code not in _WIDTHS}
ROOM_PERCENT = 97
DIVIDED_SHARE = 16  # one wrapped line in this many ends with a hyphen
_STOPS = ".:!?"
_JOINED, _DIVIDED, _ENDED, _BLANK = range(4)


def _width(line: str) -> int:
    return sum(_WIDTHS.get(ord(char), _MIDDLE) for char in line)


def _wrapped(lines: list[str], width, blank: int) -> list[bool]:
    """For each break, whether the first word of the next line had no room. ``width`` is right for one kind of font, and the
    right one finds the most full lines."""
    widths = [width(line) for line in lines]
    room = max(widths, default=0) * ROOM_PERCENT // 100
    return [bool(line and following) and following[0] not in " \t" and size + blank + width(following.split(" ", 1)[0]) > room
            for line, following, size in zip(lines, lines[1:], widths)]


def _breaks(lines: list[str]) -> list[int]:
    """What each line break was before printing: a space, nothing, the end of a paragraph, or part of a blank line."""
    wrapped = max((_wrapped(lines, width, blank) for width, blank in ((_width, _NARROW), (len, 1))), key=sum)
    divides = sum(line.endswith("-") for line, full in zip(lines, wrapped) if full) * DIVIDED_SHARE >= sum(wrapped)
    known = {word for line in lines for word in _WORD.findall(line.lower())}
    kinds = []
    for line, following, full, next_full in zip(lines, lines[1:], wrapped, [*wrapped[1:], False]):
        # A short line without a full stop after a finished sentence is a heading.
        heading = not next_full and line[-1:] in _STOPS and following[:1].isupper() and following[-1:] not in _STOPS + ",;"
        if not line or not following:
            kinds.append(_BLANK)
        elif not full or heading:
            kinds.append(_ENDED)
        else:
            broken, rest = _BROKEN.search(line), _REST.match(following)
            if broken is None or rest is None:
                kinds.append(_JOINED)
            else:
                whole, compound = (f"{broken[1]}{mark}{rest[0]}".lower() for mark in ("", "-"))
                keeps = compound in known or whole not in known and not (divides and rest[0].islower())
                kinds.append(_JOINED if keeps else _DIVIDED)
    return kinds


def printed_forms(text: bytes) -> list[tuple[str, bytes]]:
    """The different forms of UTF-8 text from printed pages, with their names."""
    plain = _LINE_END.sub(b"", text).strip(b"\n") + b"\n"
    lines = plain.decode("utf-8", errors="strict").split("\n")[:-1]
    kinds = _breaks(lines)
    ended = kinds.count(_ENDED)
    forms = {plain: "lines"}
    for gap, suffix in (("\n", ""), ("\n\n", "-spaced")):
        if gap == "\n\n" and (not ended or kinds.count(_BLANK) * 5 > ended):
            break
        for name, joined in (("lines", False), ("paragraphs", True)):
            out = []
            for line, kind in zip(lines, [*kinds, _BLANK]):
                if joined and kind == _DIVIDED:
                    out.append(line[:-1])
                elif joined and kind == _JOINED:
                    # A hyphen that belongs to the word stands before the break without a space.
                    out.append(line if line.endswith("-") and line[-2:-1].isalnum() else line + " ")
                else:
                    out.append(line + (gap if kind == _ENDED else "\n"))
            forms.setdefault("".join(out).encode(), name + suffix)
    return [(name, form) for form, name in forms.items()]
