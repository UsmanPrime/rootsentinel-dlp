"""Validate and inspect a narrow single-disk ZIP format without extracting files."""

from dataclasses import dataclass
from pathlib import PurePosixPath
from struct import Struct
import zlib

from .errors import Indeterminate

MAX_ARCHIVE_BYTES = 1024 * 1024
MAX_DIRECTORY_BYTES = 64 * 1024
MAX_ENTRIES = 16
MAX_ENTRY_BYTES = 256 * 1024
MAX_EXPANDED_BYTES = 1024 * 1024
MAX_RATIO = 32
CHUNK_BYTES = 16 * 1024

END = Struct("<4s4H2IH")
CENTRAL = Struct("<4s6H3I5H2I")
LOCAL = Struct("<4s5H3I2H")
EXTRA = Struct("<2H")
END_MAGIC = b"PK\x05\x06"
ZIP_MAGICS = (b"PK\x03\x04", b"PK\x01\x02", END_MAGIC, b"PK\x07\x08", b"PK\x06\x06", b"PK\x06\x07")
ARCHIVE_MAGICS = (b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00", b"7z\xbc\xaf'\x1c", b"Rar!\x1a\x07", b"MSCF", b"\x28\xb5\x2f\xfd")
ARCHIVE_SUFFIXES = frozenset({".zip", ".zipx", ".jar", ".war", ".apk", ".whl", ".docx", ".xlsx", ".pptx",
                              ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".cab", ".zst"})
SAFE_EXTRA = frozenset({0x000A, 0x5455, 0x7875})  # NTFS times, extended timestamp and Unix UID/GID.


@dataclass(frozen=True, slots=True)
class Member:
    index: int
    name: str
    method: int
    checksum: int
    size: int
    start: int
    stop: int


def end_record(data):
    offset = data.rfind(END_MAGIC, max(0, len(data) - END.size - 65535), len(data) - END.size + 4)
    if offset < 0 or offset + END.size > len(data):
        return None
    record = END.unpack_from(data, offset)
    if offset + END.size + record[-1] == len(data):
        return offset, record
    return None


def recognized(data):
    return data.startswith(ZIP_MAGICS) or end_record(data) is not None


def check_extra(data, start, stop):
    while start < stop:
        if start + EXTRA.size > stop:
            raise Indeterminate("ZIP_INVALID")
        identifier, length = EXTRA.unpack_from(data, start)
        start += EXTRA.size + length
        if start > stop:
            raise Indeterminate("ZIP_INVALID")
        if identifier not in SAFE_EXTRA:
            raise Indeterminate("ZIP_UNSUPPORTED")


def checked_name(raw, flags, attrs, *, allow_nested=False):
    try:
        name = raw.decode("utf-8" if flags & 0x800 else "cp437")
    except UnicodeDecodeError:
        raise Indeterminate("ZIP_INVALID") from None
    directory = name.endswith("/")
    path = name[:-1] if directory else name
    mode = (attrs >> 16) & 0xF000
    if any(not part or part in {".", ".."} or part.endswith((" ", "."))
           for part in path.split("/")) or any(ch in "\\:" or ord(ch) < 32 or ord(ch) == 127 for ch in path):
        raise Indeterminate("ZIP_UNSAFE_ENTRY")
    if mode not in (0, 0x4000 if directory else 0x8000) or attrs & 0x400 or (attrs & 0x10 and not directory):
        raise Indeterminate("ZIP_UNSAFE_ENTRY")
    if not allow_nested and not directory and PurePosixPath(path).suffix.lower() in ARCHIVE_SUFFIXES:
        raise Indeterminate("ZIP_UNSAFE_ENTRY")
    return name


def directory(data, budget, *, allow_nested=False):
    if len(data) > MAX_ARCHIVE_BYTES:
        raise Indeterminate("ZIP_LIMIT")
    end = end_record(data)
    if end is None:
        raise Indeterminate("ZIP_INVALID")
    directory_end, (_, disk, start_disk, disk_count, count, length, offset, _) = end
    if disk or start_disk or disk_count != count or count == 0xFFFF or max(length, offset) == 0xFFFFFFFF:
        raise Indeterminate("ZIP_UNSUPPORTED")
    if count > MAX_ENTRIES or length > MAX_DIRECTORY_BYTES:
        raise Indeterminate("ZIP_LIMIT")
    if offset + length != directory_end:
        raise Indeterminate("ZIP_INVALID")

    members, spans, names = [], [], set()
    position, expanded = offset, 0
    for index in range(count):
        if position + CENTRAL.size > directory_end:
            raise Indeterminate("ZIP_INVALID")
        (magic, _, version, flags, method, _, _, checksum, compressed, size, name_size, extra_size,
         comment_size, entry_disk, _, attrs, local_start) = CENTRAL.unpack_from(data, position)
        name_start = position + CENTRAL.size
        extra_start = name_start + name_size
        position = extra_start + extra_size + comment_size
        if magic != ZIP_MAGICS[1] or position > directory_end:
            raise Indeterminate("ZIP_INVALID")
        permitted = 0x800 | (0x6 if method == 8 else 0)
        if allow_nested and flags & 0x41:
            raise Indeterminate("INSPECTION_ENCRYPTED")
        if method not in (0, 8) or flags & ~permitted or entry_disk or version >= 45:
            raise Indeterminate("ZIP_UNSUPPORTED")
        check_extra(data, extra_start, extra_start + extra_size)
        raw_name = data[name_start:extra_start]
        name = checked_name(raw_name, flags, attrs, allow_nested=allow_nested)
        key = name.rstrip("/").casefold()
        if key in names:
            raise Indeterminate("ZIP_UNSAFE_ENTRY")
        names.add(key)
        expanded += size
        if size > MAX_ENTRY_BYTES or expanded > min(budget, MAX_EXPANDED_BYTES) or size > compressed * MAX_RATIO:
            raise Indeterminate("ZIP_LIMIT")
        if (method == 0 and size != compressed) or (name.endswith("/") and size):
            raise Indeterminate("ZIP_INVALID")
        if local_start + LOCAL.size > offset:
            raise Indeterminate("ZIP_INVALID")
        (local_magic, local_version, local_flags, local_method, _, _, local_crc, local_compressed,
         local_size, local_name_size, local_extra_size) = LOCAL.unpack_from(data, local_start)
        header = local_start + LOCAL.size
        extra = header + local_name_size
        start = extra + local_extra_size
        stop = start + compressed
        if (local_magic, local_version, local_flags, local_method, local_crc, local_compressed, local_size) != (
                ZIP_MAGICS[0], version, flags, method, checksum, compressed, size):
            raise Indeterminate("ZIP_INVALID")
        if stop > offset or data[header:extra] != raw_name:
            raise Indeterminate("ZIP_INVALID")
        check_extra(data, extra, start)
        spans.append((local_start, stop))
        members.append(Member(index, name, method, checksum, size, start, stop))
    previous = 0
    for start, stop in sorted(spans):
        if start != previous:
            raise Indeterminate("ZIP_INVALID")
        previous = stop
    if position != directory_end or previous != offset:
        raise Indeterminate("ZIP_INVALID")
    return members


def chunks(data, member):
    pending = memoryview(data)
    if member.method == 0:
        for position in range(member.start, member.stop, CHUNK_BYTES):
            yield pending[position:min(member.stop, position + CHUNK_BYTES)]
        return
    decoder = zlib.decompressobj(-zlib.MAX_WBITS)
    for position in range(member.start, member.stop, CHUNK_BYTES):
        current = pending[position:min(member.stop, position + CHUNK_BYTES)]
        while current:
            chunk = decoder.decompress(current, CHUNK_BYTES)
            if decoder.unused_data:
                raise Indeterminate("ZIP_INVALID")
            current = decoder.unconsumed_tail
            yield chunk
    while not decoder.eof:
        chunk = decoder.decompress(b"", CHUNK_BYTES)
        if not chunk:
            break
        yield chunk
    if not decoder.eof:
        raise Indeterminate("ZIP_INVALID")


def member_payload(data, member):
    payload, checksum = bytearray(), 0
    try:
        for chunk in chunks(data, member):
            if len(payload) + len(chunk) > member.size:
                raise Indeterminate("ZIP_INVALID")
            payload.extend(chunk)
            checksum = zlib.crc32(chunk, checksum)
    except zlib.error:
        raise Indeterminate("ZIP_INVALID") from None
    if len(payload) != member.size or checksum != member.checksum:
        raise Indeterminate("ZIP_INVALID")
    return payload


def entries(data, budget):
    for member in directory(data, budget):
        payload = member_payload(data, member)
        if recognized(payload) or payload.startswith(ARCHIVE_MAGICS) or payload[257:263] in (b"ustar\x00", b"ustar "):
            raise Indeterminate("ZIP_UNSAFE_ENTRY")
        if not member.name.endswith("/") and payload:
            yield member.index, bytes(payload)
