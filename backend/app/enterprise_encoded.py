"""Base64 inside any view, and pictures that no configuration reads.

The rs-policy-v4 step has already decoded the original upload to two levels and matched every result by its bytes. It does
not open what it finds, and it never sees text that was inside an archive or another encoding. Here a result that can be
opened, such as an archive or UTF-16 text, becomes a view and goes through the whole inspection. Every other result is a
piece: it is matched by its bytes and has no view of its own, so that the identifiers and hashes of ordinary files, which
use the same characters, do not use up the object budget.

Hexadecimal and Base32 values inside other text are pieces too. They are opened only from 256 bytes on.

The results of the rs-policy-v4 step are used again for the original upload. A second search of a large log would take
longer than an inspection may.
"""

from hashlib import sha256
from itertools import count
import re

from .content_views import _view
from .encoded_runs import encoded_runs, has_runs
from .enterprise_archives import archive_kind
from .enterprise_text import _COMBINING_UTF8, _encoded, _encoding, _valid_utf8
from .errors import Indeterminate
from .rescan import MAX_DEPTH, MIN_RUN, decode_layers, find_runs, variants
from .split_canaries import holds_marker
from .zip_inspect import ARCHIVE_MAGICS, END_MAGIC, ZIP_MAGICS


TRANSFORM = "rs-base64-v1"
RUN_TRANSFORMS = {"hex": "rs-hex-run-v1", "base32": "rs-base32-run-v1"}
_ONE_CASE_HEX = re.compile(rb"[0-9a-f]+|[0-9A-F]+")
_READABLE = (b"%PDF-", b"\x89PNG\r\n\x1a\n")
_GZIP, _BOMS = b"\x1f\x8b", (b"\xff\xfe", b"\xfe\xff")
_SIGNATURES = (*_READABLE, *_BOMS, *ZIP_MAGICS, *ARCHIVE_MAGICS, b"\xd0\xcf\x11\xe0")
# A run without padding decodes at four alignments and three are noise. Below this size a two-byte signature proves nothing.
SHORT = 256
_LINE_VIEWS = ("rs-crlf-to-lf-v1", "rs-nfc-v1")

_PICTURES = (b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"II*\x00", b"MM\x00*")
_BOXED_PICTURES = (b"avif", b"avis", b"heic", b"heix", b"mif1")


def is_opaque_picture(data):
    """An image format that no configuration reads. PNG is not one: it goes to the document parser or is held."""
    return (data.startswith(_PICTURES) or (data[:4] == b"RIFF" and data[8:12] == b"WEBP")
            or (data[4:8] == b"ftyp" and data[8:12] in _BOXED_PICTURES)
            or (data[:2] == b"BM" and len(data) > 26 and int.from_bytes(data[2:6], "little") == len(data)))


def _is_noise(data):
    """A short result that starts like gzip or UTF-16 and cannot be either."""
    if len(data) >= SHORT:
        return False
    if data.startswith(_GZIP):
        return data[2:3] != b"\x08" or data[3] > 0x1F
    if data.startswith(_BOMS):
        try:
            data.decode("utf-16")
        except UnicodeError:
            return True
    return False


def _text(data):
    return data.isascii() or _valid_utf8(data)


def _opens(data, text):
    if data.startswith((_GZIP, *_BOMS)):
        return not _is_noise(data)
    # Most results are short noise, so the full check runs only when one of its signatures can be present.
    if data.startswith(_READABLE) or (
            (len(data) >= 512 or data.startswith(_SIGNATURES) or END_MAGIC in data) and archive_kind(data) is not None):
        return True
    if data[:128].count(0) >= 12 and _encoding(data) is not None:
        return True
    if not text:
        return False
    try:
        return b"\r\n" in data or _COMBINING_UTF8.search(data) is not None or _encoded(data) is not None
    except Indeterminate:
        return True  # as a view it is refused for the same reason


class Piece:
    """One decoded result. Its place in the lineage is worked out only when something needs it."""
    __slots__ = ("parent", "ordinal", "span", "data", "transform", "_known", "_registered")

    def __init__(self, parent, ordinal, span, data, transform=TRANSFORM):
        self.parent, self.ordinal, self.span, self.data, self.transform = parent, ordinal, span, data, transform
        self._known, self._registered = None, False

    @property
    def view(self):
        if self._known is None:
            self._known = _view(self.data, parent=self.parent.view.provenance, transform_id=self.transform, ordinal=self.ordinal,
                                parent_span=self.span)
        return self._known

    def open(self, inspection):
        """The registered view, with the views that lead to it. The ledger is charged here."""
        if not self._registered:
            parent = self.parent.open(inspection)
            self._known = inspection.derive(parent, self.transform, self.ordinal, len(self.data), lambda _: self.data,
                                            parent_span=self.span)
            self._registered = True
        return self._known


class _Registered:
    def __init__(self, view):
        self.view = view

    def open(self, _inspection):
        return self.view


def reusable(segments, wanted=lambda data: False):
    """From the results of the rs-policy-v4 step, those that can be opened or searched further, with the ones around them.
    The caller lets go of the others. Returns ``(picked, segments by index, digests of pictures)``."""
    picked, needed, pictures = [], {}, set()
    for segment in segments:
        data = segment.data
        text = _text(data)
        if is_opaque_picture(data):
            pictures.add(sha256(data).hexdigest())
        if _opens(data, text):
            picked.append((segment.index, True))
        elif text and wanted(data):
            picked.append((segment.index, True))
        elif holds_marker(data) or text and len(data) >= MIN_RUN and ((segment.depth == MAX_DEPTH and find_runs(data)) or has_runs(data)):
            picked.append((segment.index, False))
        else:
            continue
        index = segment.index
        while index is not None and index not in needed:
            needed[index] = segments[index]
            index = segments[index].parent
    return picked, needed, pictures


class EncodedContent:
    """The Base64 step of one inspection. ``pieces`` maps a digest to a result that has to be matched by its bytes."""

    def __init__(self, check_time, wanted=lambda data: False, earlier=None):
        self.check_time, self.wanted, self.earlier = check_time, wanted, earlier
        self.pieces, self.pictures, self.seen, self.plain = {}, set(), set(), False

    def __call__(self, inspection, view):
        # The original upload, or the same text with other line breaks or accents, was searched by the rs-policy-v4 step.
        info = view.provenance
        while info.transform_id in _LINE_VIEWS:
            info = inspection.view(info.parent_id).provenance
        if info.id == inspection.root.provenance.id:
            self.plain = True
            return ()
        opened = []
        self._search(inspection, _Registered(view), view.data, view.provenance.depth, opened)
        return opened

    def reopen(self, inspection):
        """What the rs-policy-v4 step found in the original upload, if the upload is text."""
        if not self.plain:
            return []
        picked, segments, pictures = self.earlier or reusable(decode_layers(inspection.root.data), self.wanted)
        self.pictures |= pictures
        pieces, inside, opened = {None: _Registered(inspection.root)}, set(), []
        for index in sorted(segments):  # a segment comes after the one that holds it
            segment = segments[index]
            pieces[index] = Piece(pieces[segment.parent], index, segment.run, segment.data)
        for index, opens in picked:
            above = segments[index].parent
            if above in inside:
                inside.add(index)
                continue  # the view that holds it is searched as a whole
            digest = sha256(segments[index].data).hexdigest()
            if digest in self.seen:
                continue
            self.seen.add(digest)
            if opens:
                inside.add(index)
                opened.append(pieces[index].open(inspection))
            else:
                segment = segments[index]
                if holds_marker(segment.data):  # the rs-policy-v4 step knows only whole canaries
                    self.pieces[digest] = pieces[index]
                if segment.depth == MAX_DEPTH:
                    self._search(inspection, pieces[index], segment.data, segment.depth, opened)
                self._values(inspection, pieces[index], segment.data, segment.depth, opened)
        return opened

    def values(self, inspection, view, child=None):
        """The hexadecimal and Base32 values inside a view. ``child`` is the view of the same content decoded as a whole."""
        if child is not None:
            self.seen.add(child.provenance.sha256)
        opened = []
        self._values(inspection, _Registered(view), view.data, view.provenance.depth, opened)
        return opened

    def _values(self, inspection, parent, data, depth, opened):
        inspection.charge(work=len(data))
        for number, (name, span, decoded) in enumerate(encoded_runs(data)):
            if number % 128 == 0:
                self.check_time()
            digest = sha256(decoded).hexdigest()
            if digest in self.seen:
                continue
            self.seen.add(digest)
            inspection.charge(work=2 * len(decoded))
            piece = Piece(parent, number, span, decoded, RUN_TRANSFORMS[name])
            text = _text(decoded)
            if (len(decoded) >= SHORT and _opens(decoded, text)) or (text and self.wanted(decoded)):
                opened.append(piece.open(inspection))
                continue
            if len(decoded) >= SHORT and is_opaque_picture(decoded):
                self.pictures.add(digest)
            self.pieces[digest] = piece
            if text and len(decoded) >= MIN_RUN:
                self._inside(inspection, piece, decoded, depth + 1, opened)

    def _inside(self, inspection, piece, data, depth, opened):
        self._search(inspection, piece, data, depth, opened)
        self._values(inspection, piece, data, depth, opened)

    def _search(self, inspection, parent, data, depth, opened):
        inspection.charge(work=len(data))
        ordinals = count()
        for number, run in enumerate(find_runs(data)):
            if number % 128 == 0:
                self.check_time()
            if _ONE_CASE_HEX.fullmatch(run.text):
                continue  # a digest or identifier: encoded content of 24 bytes or more does not stay within 16 symbols
            inspection.charge(work=4 * len(run.text))
            for _, decoded in variants(run):
                digest = sha256(decoded).hexdigest()
                if digest in self.seen:
                    continue
                self.seen.add(digest)
                piece = Piece(parent, next(ordinals), (run.start, run.end), decoded)
                text = _text(decoded)
                opens = _opens(decoded, text) or (text and self.wanted(decoded))
                if depth >= inspection.remaining("depth") and (opens or text):
                    raise Indeterminate("INSPECTION_EXHAUSTED")
                if opens:
                    opened.append(piece.open(inspection))
                    continue
                if is_opaque_picture(decoded):
                    self.pictures.add(digest)
                inspection.charge(work=4 * len(decoded), derived_bytes=len(decoded))
                self.pieces[digest] = piece
                if text and len(decoded) >= MIN_RUN:
                    self._inside(inspection, piece, decoded, depth + 1, opened)
