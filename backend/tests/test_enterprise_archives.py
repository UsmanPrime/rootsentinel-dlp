from gzip import compress
from io import BytesIO
import tarfile
from zipfile import ZipFile

import pytest

from app.errors import Indeterminate

from .test_enterprise_transforms import SOURCE, enterprise_client, inspect_views, policy  # noqa: F401
from .test_gateway import release, submit
from .test_profiles import add


def tar(entries):
    output = BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, contents, kind in entries:
            member = tarfile.TarInfo(name)
            member.size = len(contents)
            member.type = kind
            archive.addfile(member, BytesIO(contents))
    return output.getvalue()


def zip_bytes(entries):
    output = BytesIO()
    with ZipFile(output, "w") as archive:
        for name, contents in entries:
            archive.writestr(name, contents)
    return output.getvalue()


def test_nested_archives_keep_distinct_duplicate_occurrences():
    inner = tar([("calibration.txt", SOURCE, tarfile.REGTYPE), ("duplicate.txt", SOURCE, tarfile.REGTYPE)])
    views = inspect_views(zip_bytes([("samples.tar", inner)]))
    source_views = [view for view in views if view.data == SOURCE]
    assert len(source_views) == 2 and source_views[0].provenance.id != source_views[1].provenance.id
    assert source_views[0].provenance.sha256 == source_views[1].provenance.sha256


@pytest.mark.parametrize("data, reason", [
    (compress(SOURCE, mtime=0)[:-1], "INSPECTION_(?:MALFORMED|EXHAUSTED)"),
    (compress(b"A" * 32768, mtime=0), "INSPECTION_EXHAUSTED"),
    (tar([("../calibration.txt", SOURCE, tarfile.REGTYPE)]), "INSPECTION_UNSUPPORTED"),
    (tar([("external.txt", b"", tarfile.SYMTYPE)]), "INSPECTION_UNSUPPORTED"),
    (tar([("calibration.txt", SOURCE, tarfile.REGTYPE)])[:700], "INSPECTION_MALFORMED"),
    (zip_bytes([("[Content_Types].xml", b"<Types/>"), ("word/document.xml", b"<document/>")]), "INSPECTION_UNSUPPORTED"),
    (b"%PDF-1.7\nSynthetic document.\n", "INSPECTION_UNSUPPORTED"),
], ids=["truncated-gzip", "expansion", "traversal", "symlink", "truncated-tar", "docx-disabled", "pdf-disabled"])
def test_unsupported_or_incomplete_archive_is_refused(data, reason):
    with pytest.raises(Indeterminate, match=reason):
        inspect_views(data)


def test_real_gateway_checks_nested_archive_and_refuses_unsafe_member(system, enterprise_client):
    add(system, "Protected archive calibration", SOURCE)
    assert policy(enterprise_client).status_code == 201
    nested = zip_bytes([("data.gz", compress(SOURCE, mtime=0))])
    blocked = submit(enterprise_client, nested).json()
    assert blocked["state"] == "BLOCKED" and release(enterprise_client, blocked["id"]).status_code == 409
    unsafe = tar([("../file", SOURCE, tarfile.REGTYPE)])
    refused = submit(enterprise_client, unsafe).json()
    assert refused["state"] == "ERROR" and not refused["release_eligible"]
    assert release(enterprise_client, refused["id"]).status_code == 409
    declared = submit(enterprise_client, b"Unreadable synthetic package", filename="artifact.zip").json()
    assert (declared["state"], declared["reason"]) == ("ERROR", "INSPECTION_MALFORMED")


def test_declared_empty_tar_verifies_end_records_without_sniffing_zero_filled_uploads(enterprise_client):
    assert policy(enterprise_client).status_code == 201
    empty = tar([])
    assert submit(enterprise_client, empty, filename="empty.tar").json()["release_eligible"]
    assert submit(enterprise_client, zip_bytes([("empty.tar", empty)])).json()["release_eligible"]
    malformed = empty[:-1] + b"x"
    denied = submit(enterprise_client, malformed, filename="empty.tar").json()
    assert denied["reason"] == "INSPECTION_MALFORMED" and not denied["release_eligible"]
    nested = submit(enterprise_client, zip_bytes([("empty.tar", malformed)])).json()
    assert nested["reason"] == "INSPECTION_MALFORMED" and not nested["release_eligible"]
