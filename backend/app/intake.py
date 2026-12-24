"""Bounded temporary intake; freeze once, unlink, and pass immutable bytes on.

    No producer-specified path, content execution, filename-based trust or release.
"""
from dataclasses import dataclass, field
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import tempfile
from uuid import uuid4

from .crypto import MAX_FILE_SIZE
from .errors import DomainError


@dataclass(frozen=True)
class FrozenInput:
    id: str
    data: bytes = field(repr=False)
    file_sha256: str | None = None


async def receive_snapshot(stream, directory: Path, limit=MAX_FILE_SIZE, *, memory_only=False) -> FrozenInput:
    if not 0 < limit <= MAX_FILE_SIZE:
        raise ValueError("Invalid intake limit")
    size = 0
    digest = sha256()
    # Exclusive random temporary handle. Removed on all exits, including cancellation.
    try:
        temporary = BytesIO() if memory_only else tempfile.TemporaryFile(mode="w+b", dir=directory, prefix="rs-")
    except OSError:
        raise DomainError("SNAPSHOT_FAILURE", 503) from None
    with temporary as snapshot:
        async for part in stream:
            if type(part) is not bytes:
                raise DomainError("INVALID_STREAM", 400)
            size += len(part)
            if size > limit:
                raise DomainError("INPUT_TOO_LARGE", 413)
            try:
                if snapshot.write(part) != len(part):
                    raise DomainError("SNAPSHOT_FAILURE", 503)
            except OSError:
                raise DomainError("SNAPSHOT_FAILURE", 503) from None
            digest.update(part)
        try:
            if memory_only:
                data = snapshot.getvalue()
            else:
                snapshot.seek(0)
                data = snapshot.read(limit + 1)
        except OSError:
            raise DomainError("SNAPSHOT_FAILURE", 503) from None
        if len(data) != size:
            raise DomainError("SNAPSHOT_FAILURE", 503)
        return FrozenInput(str(uuid4()), data, digest.hexdigest())
