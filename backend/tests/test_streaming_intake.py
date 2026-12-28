import asyncio
from hashlib import sha256
import random
from uuid import uuid4

import pytest

from app import intake
from app.errors import DomainError, Indeterminate
from app.scans import run_scan


@pytest.mark.parametrize("memory_only", [False, True])
def test_incremental_digest_is_partition_independent(tmp_path, memory_only):
    random_bytes = random.Random(17)
    data = random_bytes.randbytes(32768)

    async def chunks(seed):
        sizes = random.Random(seed)
        offset = 0
        while offset < len(data):
            size = sizes.randint(1, 2048)
            yield data[offset:offset + size]
            offset += size

    for seed in range(8):
        snapshot = asyncio.run(intake.receive_snapshot(chunks(seed), tmp_path, limit=len(data), memory_only=memory_only))
        assert snapshot.data == data and snapshot.file_sha256 == sha256(data).hexdigest()
    assert not list(tmp_path.iterdir())


def test_cancelled_upload_removes_temporary_handle(tmp_path):
    async def cancelled():
        yield b"Partial synthetic upload"
        raise asyncio.CancelledError

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(intake.receive_snapshot(cancelled(), tmp_path))
    assert not list(tmp_path.iterdir())


def test_storage_exhaustion_refuses_without_a_snapshot(tmp_path, monkeypatch):
    def exhausted(*_args, **_kwargs):
        raise OSError("synthetic disk exhaustion")

    async def chunks():
        yield b"Synthetic upload"

    monkeypatch.setattr(intake.tempfile, "TemporaryFile", exhausted)
    with pytest.raises(DomainError, match="SNAPSHOT_FAILURE"):
        asyncio.run(intake.receive_snapshot(chunks(), tmp_path))


def test_scan_refuses_when_frozen_bytes_differ_from_the_stream_digest(system):
    _, db, actors, _ = system
    snapshot = intake.FrozenInput(str(uuid4()), b"Mutated synthetic file", sha256(b"Original synthetic file").hexdigest())
    with pytest.raises(Indeterminate, match="SNAPSHOT_INTEGRITY_FAILURE"), db.transaction() as session:
        run_scan(session, actors["employee"], "synthetic.bin", snapshot)
