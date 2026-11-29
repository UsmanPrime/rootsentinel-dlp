from contextlib import nullcontext
import os
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest

from app.snapshots import SnapshotStore


def test_candidates_skip_snapshot_removed_before_stat(tmp_path, monkeypatch):
    store = SnapshotStore(tmp_path)
    gone_id, retained_id = str(uuid4()), str(uuid4())
    gone, retained = store.path(gone_id), store.path(retained_id)
    for path in (gone, retained):
        path.write_bytes(b"synthetic snapshot")
    retained_mtime = retained.stat().st_mtime

    def stat_removed(*, follow_symlinks):
        store.remove(gone_id)
        return gone.stat(follow_symlinks=follow_symlinks)

    remaining_stat = Mock(wraps=retained.stat)
    entries = [
        SimpleNamespace(name=gone.name, stat=stat_removed),
        SimpleNamespace(name=retained.name, stat=remaining_stat),
    ]
    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", lambda _: nullcontext(iter(entries)))
        assert store.candidates(limit=1) == [(retained_id, retained_mtime)]
        assert store.pending()

    remaining_stat.assert_called_with(follow_symlinks=False)
    retained.unlink()
    assert not store.pending()


@pytest.mark.parametrize("error", [PermissionError, OSError])
def test_pending_propagates_unexpected_snapshot_stat_errors(tmp_path, monkeypatch, error):
    store = SnapshotStore(tmp_path)
    failure = error("synthetic stat failure")
    stat = Mock(side_effect=failure)
    entry = SimpleNamespace(name=f"{uuid4()}.blob", stat=stat)

    with monkeypatch.context() as patch:
        patch.setattr(os, "scandir", lambda _: nullcontext(iter([entry])))
        with pytest.raises(error) as raised:
            store.pending()

    assert raised.value is failure
    stat.assert_called_once_with(follow_symlinks=False)


def test_pending_propagates_missing_snapshot_directory(tmp_path):
    store = SnapshotStore(tmp_path / "snapshots")
    store.root.rmdir()

    with pytest.raises(FileNotFoundError):
        store.pending()
