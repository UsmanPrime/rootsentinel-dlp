"""Bounded archive views. Archive names are validated, then discarded rather than persisted."""

from dataclasses import dataclass
import zlib

from . import zip_inspect
from .content_views import ContentView, Inspection
from .errors import Indeterminate


_BLOCK = 512
_END = bytes(2 * _BLOCK)
_TAR_MAGIC = (b"ustar\x00", b"ustar ")
_GZIP = b"\x1f\x8b"
_OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_DOCUMENTS = frozenset({"pdf", "docx", "doc", "docm", "xlsx", "xls", "xlsm", "pptx", "ppt", "pptm"})
_DECLARED = {"zip": "zip", "tar": "tar", "tgz": "gzip", "gz": "gzip"}


def archive_kind(data: bytes, declared: str | None = None) -> str | None:
    if data.startswith(_GZIP):
        return "gzip"
    if len(data) >= _BLOCK and data[257:263] in _TAR_MAGIC:
        return "tar"
    # A headerless empty TAR is indistinguishable from arbitrary zero-filled bytes.
    if declared == "tar" and data.startswith(_END):
        return "tar"
    if data.startswith((b"%PDF-", _OLE)) or data.startswith(zip_inspect.ARCHIVE_MAGICS):
        return "unsupported"
    if zip_inspect.recognized(data):
        return "zip"
    return None


def declared_kind(filename: str) -> str | None:
    _, separator, extension = filename.rpartition(".")
    if not separator:
        return None
    extension = extension.casefold()
    if extension in _DOCUMENTS:
        return "unsupported"
    return _DECLARED.get(extension, "unsupported" if f".{extension}" in zip_inspect.ARCHIVE_SUFFIXES else None)


def _check_declared(inspection: Inspection, data: bytes, filename: str):
    expected = declared_kind(filename)
    if expected is not None:
        inspection.charge(work=len(data))
        actual = archive_kind(data, expected)
        if expected == "unsupported" or actual == "unsupported":
            raise Indeterminate("INSPECTION_UNSUPPORTED")
        if expected != actual:
            raise Indeterminate("INSPECTION_MALFORMED")
        if expected == "tar" and data.startswith(_END):
            _tar_members(data, inspection)


def _gzip(data: bytes, expected: int) -> bytes:
    decoder = zlib.decompressobj(zlib.MAX_WBITS + 16)
    try:
        payload = decoder.decompress(data, expected + 1)
    except zlib.error:
        raise Indeterminate("INSPECTION_MALFORMED") from None
    if len(payload) > expected or decoder.unconsumed_tail or decoder.unused_data or not decoder.eof:
        raise Indeterminate("INSPECTION_MALFORMED")
    if len(payload) != expected:
        raise Indeterminate("INSPECTION_MALFORMED")
    return payload


def _octal(field: bytes) -> int:
    value = field.strip(b"\x00 ")
    if not value or any(byte < 48 or byte > 55 for byte in value):
        raise Indeterminate("INSPECTION_MALFORMED")
    return int(value, 8)


def _name(field: bytes) -> bytes:
    name, _, remainder = field.partition(b"\x00")
    if any(remainder):
        raise Indeterminate("INSPECTION_MALFORMED")
    return name


@dataclass(frozen=True)
class TarMember:
    ordinal: int
    start: int
    size: int
    name: str


def _tar_members(data: bytes, inspection: Inspection) -> list[TarMember]:
    members, names = [], set()
    offset = count = 0
    while offset + _BLOCK <= len(data):
        if data.startswith(_END, offset):
            end = offset + len(_END)
            if len(data) % _BLOCK or any(memoryview(data)[end:]):
                raise Indeterminate("INSPECTION_MALFORMED")
            return members
        inspection.charge(objects=1)
        if count >= zip_inspect.MAX_ENTRIES:
            raise Indeterminate("INSPECTION_EXHAUSTED")
        header = data[offset:offset + _BLOCK]
        if header[257:263] not in _TAR_MAGIC or _octal(header[148:156]) != (
                sum(header[:148]) + 8 * 32 + sum(header[156:])):
            raise Indeterminate("INSPECTION_MALFORMED")
        kind = header[156:157]
        if kind not in (b"0", b"\x00", b"5") or any(header[157:257]):
            raise Indeterminate("INSPECTION_UNSUPPORTED")
        leaf, prefix = _name(header[:100]), _name(header[345:500])
        if not leaf:
            raise Indeterminate("INSPECTION_MALFORMED")
        try:
            path = (prefix + b"/" + leaf if prefix else leaf).decode("utf-8")
        except UnicodeError:
            raise Indeterminate("INSPECTION_MALFORMED") from None
        path = path.removesuffix("/") if kind == b"5" else path
        key = path.casefold()
        if key in names or any(part in ("", ".", "..") or part.endswith((" ", ".")) for part in path.split("/")) \
                or any(char in "\\:" or ord(char) < 32 or ord(char) == 127 for char in path):
            raise Indeterminate("INSPECTION_UNSUPPORTED")
        names.add(key)
        size = _octal(header[124:136])
        start = offset + _BLOCK
        stop = start + size
        offset = start + (-(-size // _BLOCK)) * _BLOCK
        if offset > len(data) or any(memoryview(data)[stop:offset]) or (kind == b"5" and size):
            raise Indeterminate("INSPECTION_MALFORMED")
        if size > zip_inspect.MAX_ENTRY_BYTES:
            raise Indeterminate("INSPECTION_EXHAUSTED")
        if size:
            members.append(TarMember(count, start, size, path))
        elif kind != b"5":
            _check_declared(inspection, b"", path)
        count += 1
    raise Indeterminate("INSPECTION_MALFORMED")


def derive_archive(inspection: Inspection, parent: ContentView, kind: str) -> tuple[ContentView, ...]:
    data = parent.data
    if kind == "unsupported":
        raise Indeterminate("INSPECTION_UNSUPPORTED")
    if len(data) > zip_inspect.MAX_ARCHIVE_BYTES:
        raise Indeterminate("INSPECTION_EXHAUSTED")
    inspection.charge(work=3 * len(data), objects=1)
    if kind == "gzip":
        if len(data) < 18:
            raise Indeterminate("INSPECTION_MALFORMED")
        size = int.from_bytes(data[-4:], "little")
        if size > zip_inspect.MAX_EXPANDED_BYTES or size > len(data) * zip_inspect.MAX_RATIO:
            raise Indeterminate("INSPECTION_EXHAUSTED")
        inspection.charge(work=2 * size)
        # zlib may allocate one extra byte to detect a false trailer size.
        return (inspection.derive(parent, "rs-gzip-v1", 0, size + 1, lambda limit: _gzip(data, limit - 1),
                                  exact_size=False),)
    if kind == "tar":
        children = []
        for member in _tar_members(data, inspection):
            child = inspection.derive(parent, "rs-tar-member-v1", member.ordinal, member.size,
                                      lambda _, item=member: data[item.start:item.start + item.size],
                                      parent_span=(member.start, member.start + member.size))
            _check_declared(inspection, child.data, member.name)
            children.append(child)
        return tuple(children)

    # Directory parsing is capped by the existing ZIP validator. DOCX is held until a qualified isolated parser is available.
    members = zip_inspect.directory(data, inspection.remaining("derived_bytes"), allow_nested=True)
    inspection.charge(objects=len(members), work=2 * sum(member.size for member in members))
    names = {member.name.casefold() for member in members}
    if "[content_types].xml" in names and any(name.startswith(("word/", "ppt/", "xl/")) for name in names):
        raise Indeterminate("INSPECTION_UNSUPPORTED")
    children = []
    for member in members:
        if member.name.endswith("/"):
            # A zero-length directory still has compressed structure and CRC to verify.
            zip_inspect.member_payload(data, member)
            continue
        span = (member.start, member.stop) if member.start < member.stop else None
        child = inspection.derive(parent, "rs-zip-member-v1", member.index, member.size,
                                  lambda _, entry=member: bytes(zip_inspect.member_payload(data, entry)),
                                  parent_span=span)
        _check_declared(inspection, child.data, member.name)
        children.append(child)
    return tuple(children)
