"""Retained, generated-name snapshots. Nothing is exposed as static content."""
from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
import re
from typing import Protocol
from uuid import UUID

from .crypto import MAX_FILE_SIZE
from .errors import DomainError
from .private_files import private_directory, read_private, sync_directory, write_exclusive


@dataclass(frozen=True)
class SnapshotRef:
    id: str
    size: int
    sha256: str

    def __post_init__(self):
        if (not isinstance(self.id, str) or str(UUID(self.id)) != self.id or type(self.size) is not int
                or not 0 <= self.size <= MAX_FILE_SIZE or not re.fullmatch(r"[a-f0-9]{64}", self.sha256)):
            raise ValueError("Invalid immutable snapshot reference")

    def verify(self, data: bytes) -> bytes:
        if type(data) is not bytes or len(data) != self.size or not compare_digest(sha256(data).hexdigest(), self.sha256):
            raise DomainError("SNAPSHOT_INTEGRITY_FAILURE", 503)
        return data


class RetainedSnapshots(Protocol):
    def save(self, snapshot) -> None: ...
    def capture(self, identifier: str) -> bytes: ...
    def remove(self, identifier: str) -> None: ...
    def pending(self) -> bool: ...
    def candidates(self, limit: int = 100) -> list[tuple[str, float]]: ...


class SnapshotStore:
    def __init__(self, root):
        self.root = root
        private_directory(root)

    def path(self, identifier):
        if str(UUID(identifier)) != identifier:
            raise DomainError("INVALID_SNAPSHOT_ID", 503)
        return self.root / (identifier + ".blob")

    def save(self, snapshot):
        if type(snapshot.data) is not bytes or len(snapshot.data) > MAX_FILE_SIZE:
            raise DomainError("INPUT_TOO_LARGE", 413)
        private_directory(self.root)
        target = self.path(snapshot.id)
        created = False
        try:
            # Never overwrite a previously retained snapshot.
            write_exclusive(target, snapshot.data)
            created = True
            sync_directory(self.root)
        except BaseException:
            if created:
                target.unlink(missing_ok=True)
            raise

    def capture(self, identifier):
        private_directory(self.root)
        return read_private(self.path(identifier), MAX_FILE_SIZE)

    def remove(self, identifier):
        private_directory(self.root)
        # unlink never follows a leaf symlink; only generated UUID names accepted.
        self.path(identifier).unlink(missing_ok=True)

    def pending(self):
        """True when at least one retained snapshot file exists. Reads the directory only, never the database."""
        return bool(self.candidates(1))

    def candidates(self, limit=100):
        import os
        result = []
        with os.scandir(self.root) as entries:
            for inspected, entry in enumerate(entries):
                if inspected >= 1000:
                    break
                if re.fullmatch(r"[0-9a-f-]{36}\.blob", entry.name):
                    try:
                        identifier = str(UUID(entry.name[:-5]))
                    except ValueError:
                        continue
                    try:
                        modified = entry.stat(follow_symlinks=False).st_mtime
                    except FileNotFoundError:
                        continue
                    result.append((identifier, modified))
                if len(result) >= limit:
                    break
        return result
