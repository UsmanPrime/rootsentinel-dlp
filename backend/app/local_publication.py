"""Atomic, no-overwrite publication to an explicitly configured synthetic sink."""

from hashlib import sha256
from hmac import compare_digest
import os
from uuid import UUID

from .errors import DomainError
from .private_files import private_directory, read_private, sync_directory, write_exclusive
from .settings import MAX_UPLOAD_BYTES


def observe_publication(root, identifier, expected):
    if str(UUID(identifier)) != identifier:
        raise ValueError("Invalid publication identity")
    if not root.exists():
        return False
    private_directory(root)
    target = root / (identifier + ".blob")
    staging = root / ".staging"
    part = staging / (identifier + ".part")
    try:
        # Recover only the extra link created by our own atomic publication.
        if not part.is_symlink() and not target.is_symlink() and part.stat().st_nlink == 2 and os.path.samefile(part, target):
            private_directory(staging)
            part.unlink()
            sync_directory(staging)
    except FileNotFoundError:
        pass
    try:
        data = read_private(target, MAX_UPLOAD_BYTES)
    except FileNotFoundError:
        return False
    if not compare_digest(sha256(data).hexdigest(), expected):
        raise DomainError("CONNECTOR_DESTINATION_CONFLICT", 409)
    return True


def publish_once(root, identifier, data, expected):
    if str(UUID(identifier)) != identifier or not compare_digest(sha256(data).hexdigest(), expected):
        raise DomainError("CONNECTOR_CONTENT_MISMATCH", 409)
    private_directory(root)
    staging = root / ".staging"
    private_directory(staging)
    temporary = staging / (identifier + ".part")
    target = root / (identifier + ".blob")
    try:
        write_exclusive(temporary, data)
        try:
            if os.name == "nt":
                os.rename(temporary, target)
            else:
                os.link(temporary, target, follow_symlinks=False)
        except FileExistsError:
            if not observe_publication(root, identifier, expected):
                raise DomainError("CONNECTOR_DESTINATION_CONFLICT", 409) from None
    finally:
        temporary.unlink(missing_ok=True)
    sync_directory(root)
    sync_directory(staging)
