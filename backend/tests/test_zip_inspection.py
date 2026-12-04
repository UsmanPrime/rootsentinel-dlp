"""Bounded archive inspection and transfer enforcement."""

from io import BytesIO
from random import Random
from struct import pack_into
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

import pytest

from app import transforms, zip_inspect
from app.crypto import fingerprint_bytes
from app.errors import Indeterminate
from app.policy import RULE_SET_V5, RULE_SET_V6

from .test_gateway import release
from .test_profiles import add, use_rule_set
from .test_receipts import configured  # noqa: F401
from .test_transforms import transfer
from .test_visitor import start  # noqa: F401


def archive(*members, method=ZIP_DEFLATED, comment=b""):
    output = BytesIO()
    with ZipFile(output, "w") as bundle:
        bundle.comment = comment
        for name, payload in members:
            bundle.writestr(name, payload, compress_type=method)
    return output.getvalue()


def edit(data, changes):
    result = bytearray(data)
    for format_, offset, value in changes:
        pack_into(format_, result, offset, value)
    return bytes(result)


def test_valid_zip_and_deflate_stream_chunks():
    raw = Random(41).randbytes(50_000)
    data = archive(("folder/", b""), ("folder/file.txt", raw), comment=b"test comment")
    directory = zip_inspect.directory(data, len(raw))
    assert [len(chunk) for chunk in zip_inspect.chunks(data, directory[1]) if chunk]
    assert all(len(chunk) <= zip_inspect.CHUNK_BYTES for chunk in zip_inspect.chunks(data, directory[1]))
    assert list(zip_inspect.entries(data, len(raw))) == [(1, raw)]
    assert list(zip_inspect.entries(archive(), 0)) == []


def test_structure_compression_crc_paths_encryption_and_nesting():
    name, raw = "file.txt", b"public note"
    data = archive((name, raw), method=ZIP_STORED)
    central = data.index(b"PK\x01\x02")
    ending = data.index(b"PK\x05\x06")
    start = zip_inspect.LOCAL.size + len(name)
    symlink = ZipInfo("link")
    symlink.create_system = 3
    symlink.external_attr = 0o120777 << 16
    for bad, reason in (
        (data[:15], "ZIP_INVALID"),
        (data + b"x", "ZIP_INVALID"),
        (edit(data, [("<I", ending + 16, central + 1)]), "ZIP_INVALID"),
        (edit(data, [("<I", central + 42, 1)]), "ZIP_INVALID"),
        (edit(data, [("<B", start, 0)]), "ZIP_INVALID"),
        (edit(data, [("<H", 6, 1), ("<H", central + 8, 1)]), "ZIP_UNSUPPORTED"),
        (edit(data, [("<H", 6, 8), ("<H", central + 8, 8)]), "ZIP_UNSUPPORTED"),
        (edit(data, [("<H", 8, 12), ("<H", central + 10, 12)]), "ZIP_UNSUPPORTED"),
        (archive(("../outside", raw)), "ZIP_UNSAFE_ENTRY"),
        (archive(("/absolute", raw)), "ZIP_UNSAFE_ENTRY"),
        (archive(("C:\\windows", raw)), "ZIP_UNSAFE_ENTRY"),
        (archive((symlink, raw)), "ZIP_UNSAFE_ENTRY"),
        (archive(("first.txt", raw), ("FIRST.TXT", raw)), "ZIP_UNSAFE_ENTRY"),
        (archive(("opaque.bin", data)), "ZIP_UNSAFE_ENTRY"),
    ):
        assert zip_inspect.recognized(bad)
        with pytest.raises(Indeterminate, match=reason):
            list(zip_inspect.entries(bad, 100_000))


def test_size_ratio_and_budget_bounds(monkeypatch):
    raw = b"#" * 1200
    expanded = archive(("one", raw), ("two", raw), method=ZIP_STORED)
    with pytest.raises(Indeterminate, match="ZIP_LIMIT"):
        list(zip_inspect.entries(expanded, len(raw) * 2 - 1))
    assert len(list(zip_inspect.entries(expanded, len(raw) * 2))) == 2
    with pytest.raises(Indeterminate, match="ZIP_LIMIT"):
        list(zip_inspect.entries(archive(("repeated", raw)), len(raw)))
    for bound, limit in (
        ("MAX_ARCHIVE_BYTES", len(expanded) - 1), ("MAX_ENTRIES", 1),
        ("MAX_ENTRY_BYTES", len(raw) - 1), ("MAX_EXPANDED_BYTES", len(raw) * 2 - 1),
        ("MAX_DIRECTORY_BYTES", zip_inspect.CENTRAL.size),
    ):
        with monkeypatch.context() as patch:
            patch.setattr(zip_inspect, bound, limit)
            with pytest.raises(Indeterminate, match="ZIP_LIMIT"):
                list(zip_inspect.entries(expanded, len(raw) * 2))


def test_archive_entries_are_independent_with_existing_thresholds(system, client, login, monkeypatch):
    shared = b"#" * 1024
    add(system, "Single protected block", shared + b"\nProtected suffix")
    payload = archive(("one", shared + b"1"), ("two", shared + b"2"), method=ZIP_STORED)
    use_rule_set(system, RULE_SET_V6, threshold=1025, cdc_threshold=10485760, winnowing_threshold=2097152)
    login(client)
    item = transfer(client, payload)
    assert item["state"] == "ALLOWED"
    evidence = [p for p in item["scan"]["detection"]["profiles"]
                if p.get("transform") and p["profile_id"] == "rs-fixed-sha256-v1"]
    assert [(p["transform"]["member_index"], p["matches"][0]["matched_bytes"]) for p in evidence] == [
        (0, 1024), (1, 1024)
    ]
    use_rule_set(system, RULE_SET_V6, threshold=1024)
    assert transfer(client, payload)["reason"] == "ZIP_BLOCK_THRESHOLD_MET"
    monkeypatch.setattr(transforms, "LOOKUP_ROWS_PER_KIND", 0)
    unavailable = transfer(client, payload)
    assert (unavailable["state"], unavailable["reason"]) == ("ERROR", "ZIP_LIMIT")
    assert release(client, unavailable["id"]).status_code == 409


def test_protected_benign_and_invalid_zip_release(system, start, credentials, configured):
    env = start(receipt_key_file=configured.receipt_key_file)
    raw = b"Internal synthetic grid schedule\n" * 9
    add(system, "ZIP demonstration asset", raw)
    use_rule_set(system, RULE_SET_V6, block_enabled=False)
    client = env.signed_in("admin", credentials[0])
    for method in (ZIP_STORED, ZIP_DEFLATED):
        payload = archive(("short-note.txt", raw), method=method)
        item = transfer(client, payload)
        assert (item["state"], item["reason"]) == ("BLOCKED", "ZIP_EXACT_PROTECTED_FILE")
        assert item["scan"]["detection"]["manifest"] == fingerprint_bytes(payload).manifest.to_dict()
        path = f"/api/v1/transfers/{item['id']}/receipt"
        receipt = client.get(path).json()
        assert receipt["payload"]["file_sha256"] == item["file_sha256"]
        assert client.post(path + "/verify", json=receipt).json()["valid"]
        assert release(client, item["id"]).status_code == 409
    benign = archive(("public.txt", b"Public notes for the garden meeting."))
    item = transfer(client, benign)
    assert item["state"] == "ALLOWED"
    response = release(client, item["id"])
    assert response.status_code == 200 and response.content == benign
    assert release(client, item["id"]).status_code == 409
    for data, reason in (
        (benign + b"x", "ZIP_INVALID"),
        (archive(("../public.txt", b"public note")), "ZIP_UNSAFE_ENTRY"),
        (archive(("nested.txt", benign)), "ZIP_UNSAFE_ENTRY"),
    ):
        refused = transfer(client, data)
        assert (refused["state"], refused["reason"]) == ("ERROR", reason)
        assert release(client, refused["id"]).status_code == 409
    assert client.post("/api/v1/audit/verify").json()["valid"]


def test_v6_zip_opt_in_and_audited_rollback(system, client, login):
    raw = b"Synthetic rehearsal checklist\n" * 19
    add(system, "ZIP rollback control", raw)
    use_rule_set(system, RULE_SET_V5)
    login(client)
    payload = archive(("checklist.txt", raw))
    assert transfer(client, payload)["state"] == "ALLOWED"
    policy_ids = []
    for rule, outcome in ((RULE_SET_V6, "BLOCKED"), (RULE_SET_V5, "ALLOWED")):
        policy = client.get("/api/v1/policies/active").json()
        changed = client.post("/api/v1/policies", json={"expected_version": policy["id"], "rule_set": rule})
        assert changed.status_code == 201
        policy_ids.append(changed.json()["id"])
        assert transfer(client, payload)["state"] == outcome
    events = client.get("/api/v1/audit/events").json()["events"]
    recorded = {item["event"]["details"]["policy_id"] for item in events if item["event"]["kind"] == "POLICY_CHANGED"}
    assert set(policy_ids) <= recorded
    assert client.post("/api/v1/audit/verify").json()["valid"]


def test_prior_v6_decisions_take_precedence_over_zip_refusal(system, client, login):
    source = b"PK\x03\x04protected synthetic note\n"
    add(system, "Text with a ZIP signature", source)
    use_rule_set(system, RULE_SET_V6, block_enabled=False)
    login(client)
    payload = source.replace(b"\n", b"\r\n")
    assert zip_inspect.recognized(payload)
    assert transfer(client, payload)["reason"] == "NORMALIZED_EXACT_PROTECTED_FILE"
