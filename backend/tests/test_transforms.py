"""Opt-in transformed views preserve raw manifests and release enforcement."""

from base64 import b32encode, encodebytes
from binascii import unhexlify
from codecs import BOM_UTF16_BE, BOM_UTF16_LE

from alembic import command
import pytest
from sqlalchemy import text

from app import transforms
from app.canaries import synthetic_decoy
from app.crypto import fingerprint_bytes
from app.errors import Indeterminate
from app.policy import RULE_SET_V5, RULE_SET_V6, RULE_SETS
from app.synthetic import source_sample

from .rescan_support import add_canary
from .test_gateway import release, submit
from .test_profiles import add, use_rule_set
from .test_receipts import configured  # noqa: F401
from .test_visitor import start  # noqa: F401


def utf16(text, *, big_endian=False):
    if big_endian:
        return BOM_UTF16_BE + text.encode("utf-16-be")
    return BOM_UTF16_LE + text.encode("utf-16-le")


def transfer(client, data):
    response = submit(client, data)
    assert response.status_code == 201
    return response.json()


def test_v6_is_opt_in_and_preserves_v1_to_v5_verdicts(system, client, login):
    source = source_sample()
    add(system, "LF synthetic source", source)
    login(client)
    transformed = utf16(source.decode())
    for rule in RULE_SETS:
        if rule == RULE_SET_V6:
            break
        use_rule_set(system, rule)
        raw = transfer(client, source)
        variant = transfer(client, transformed)
        assert raw["scan"]["decision"]["reason"] == "EXACT_PROTECTED_FILE"
        assert variant["state"] == "ALLOWED"
        assert all("transform" not in p for p in variant["scan"]["detection"]["profiles"])

    current = client.get("/api/v1/policies/active").json()
    changed = client.post("/api/v1/policies", json={
        "expected_version": current["id"], "rule_set": RULE_SET_V6,
    })
    assert changed.status_code == 201 and changed.json()["rule_set"] == RULE_SET_V6
    assert changed.json()["winnowing_threshold"] == current["winnowing_threshold"]
    assert transfer(client, transformed)["scan"]["decision"]["reason"] == "NORMALIZED_EXACT_PROTECTED_FILE"
    assert transfer(client, source)["scan"]["decision"]["reason"] == "EXACT_PROTECTED_FILE"
    use_rule_set(system, RULE_SET_V5)
    assert transfer(client, transformed)["state"] == "ALLOWED"


def test_le_be_crlf_and_combined_views_keep_the_original_manifest(system, client, login):
    source = source_sample()
    add(system, "Canonical source", source)
    use_rule_set(system, RULE_SET_V6, block_enabled=False)
    login(client)
    text = source.decode()
    windows = text.replace("\n", "\r\n")
    for payload, steps in (
        (utf16(text), ["utf16-le"]),
        (utf16(text, big_endian=True), ["utf16-be"]),
        (windows.encode(), ["crlf-to-lf"]),
        (utf16(windows, big_endian=True), ["utf16-be", "crlf-to-lf"]),
    ):
        result = transfer(client, payload)
        assert result["state"] == "BLOCKED" and not result["release_eligible"]
        scan = result["scan"]
        assert scan["decision"]["reason"] == "NORMALIZED_EXACT_PROTECTED_FILE"
        detection = scan["detection"]
        assert detection["manifest"] == fingerprint_bytes(payload).manifest.to_dict()
        assert any(p.get("transform") == {"steps": steps, "transformed_size": len(source)}
                   for p in detection["profiles"])
        assert client.get(f"/api/v1/scans/{scan['id']}").json() == scan
        denied = release(client, result["id"])
        assert denied.status_code == 409 and payload not in denied.content


def test_views_cannot_add_matching_bytes_and_threshold_is_inclusive(system, client, login):
    shared = b"#" * 1024
    add(system, "One matching block", shared + b"\nProtected suffix.")
    use_rule_set(system, RULE_SET_V6, threshold=1025, cdc_threshold=10485760, winnowing_threshold=2097152)
    login(client)
    payload = utf16(shared.decode() + "\r\nOther suffix.")
    result = transfer(client, payload)
    assert result["state"] == "ALLOWED"
    partials = [p for p in result["scan"]["detection"]["profiles"]
                if p.get("transform") and p["profile_id"] == "rs-fixed-sha256-v1"]
    assert len(partials) == 2
    assert [p["matches"][0]["matched_bytes"] for p in partials] == [1024, 1024]
    use_rule_set(system, RULE_SET_V6, threshold=1024)
    assert transfer(client, payload)["reason"] == "NORMALIZED_BLOCK_THRESHOLD_MET"


def test_canary_blocks_with_partial_matching_disabled_in_both_paths(system, client, login):
    add_canary(system)
    use_rule_set(system, RULE_SET_V6, block_enabled=False)
    login(client)
    canary = synthetic_decoy()
    legacy = transfer(client, encodebytes(canary))
    assert legacy["reason"] == "CANARY_TOKEN_MATCHED"
    assert all("transform" not in p for p in legacy["scan"]["detection"]["profiles"])
    normalized = transfer(client, utf16(canary.decode()))
    assert normalized["reason"] == "CANARY_TOKEN_MATCHED"
    assert any(p.get("transform") and p["profile_id"] == "rs-canary-v1"
               for p in normalized["scan"]["detection"]["profiles"])


@pytest.mark.parametrize("invalid", [b"\xff\xfeA", b"\xff\xfe\x00\xd8", b"\xfe\xff\xdc\x00"])
def test_malformed_marked_text_is_indeterminate(invalid):
    with pytest.raises(Indeterminate, match="NORMALIZATION_INVALID_TEXT"):
        transforms.candidates(invalid)


def test_byte_and_lookup_limits_and_invalid_text_never_release(system, client, login, monkeypatch):
    source = source_sample()
    add(system, "Bounded source", source)
    use_rule_set(system, RULE_SET_V6)
    login(client)
    malformed = transfer(client, BOM_UTF16_LE + b"A")
    assert (malformed["state"], malformed["reason"]) == ("ERROR", "NORMALIZATION_INVALID_TEXT")
    assert release(client, malformed["id"]).status_code == 409

    windows = source.replace(b"\n", b"\r\n")
    payload = utf16(windows.decode())
    total = len(windows) + len(source)
    monkeypatch.setattr(transforms, "MAX_TRANSFORM_BYTES", total)
    assert transfer(client, payload)["reason"] == "NORMALIZED_EXACT_PROTECTED_FILE"
    monkeypatch.setattr(transforms, "MAX_TRANSFORM_BYTES", total - 1)
    exhausted = transfer(client, payload)
    assert (exhausted["state"], exhausted["reason"]) == ("ERROR", "NORMALIZATION_LIMIT")
    assert release(client, exhausted["id"]).status_code == 409
    assert transfer(client, source)["reason"] == "EXACT_PROTECTED_FILE"

    monkeypatch.setattr(transforms, "LOOKUP_ROWS_PER_KIND", 0)
    lookup = transfer(client, utf16(source.decode()))
    assert (lookup["state"], lookup["reason"]) == ("ERROR", "NORMALIZATION_LIMIT")
    assert release(client, lookup["id"]).status_code == 409


def test_visitor_scope_and_verified_release_use_original_bytes(system, start, credentials, configured):
    env = start(receipt_key_file=configured.receipt_key_file)
    private = "Internal synthetic workshop times\n" * 50
    add(system, "Operational fixture", private.encode())
    use_rule_set(system, RULE_SET_V6)
    admin = env.signed_in("admin", credentials[0])
    visitor = env.visitor()
    private_copy = utf16(private)
    assert transfer(admin, private_copy)["reason"] == "NORMALIZED_EXACT_PROTECTED_FILE"
    invisible = transfer(visitor, private_copy)
    assert invisible["state"] == "ALLOWED" and not invisible["scan"]["detection"]["matches"]
    assert all("transform" not in p for p in invisible["scan"]["detection"]["profiles"])
    source = transfer(visitor, utf16(source_sample().decode()))
    assert source["state"] == "BLOCKED"
    assert release(visitor, source["id"]).status_code == 409
    assert visitor.get("/api/v1/assets").status_code == 403
    assert visitor.get("/api/v1/audit/events").status_code == 403

    benign = utf16("Café 🌿\r\nPublic timetable\r\n", big_endian=True)
    allowed = transfer(visitor, benign)
    assert allowed["state"] == "ALLOWED" and allowed["scan"]["release_authorized"] is False
    assert visitor.get(f"/api/v1/transfers/{allowed['id']}/receipt").status_code == 403
    downloaded = release(visitor, allowed["id"])
    assert downloaded.status_code == 200 and downloaded.content == benign
    assert release(visitor, allowed["id"]).status_code == 409
    account_transfer = transfer(admin, benign)
    receipt_path = f"/api/v1/transfers/{account_transfer['id']}/receipt"
    receipt_response = admin.get(receipt_path)
    assert receipt_response.status_code == 200
    receipt = receipt_response.json()
    assert receipt["payload"]["file_sha256"] == account_transfer["file_sha256"]
    assert admin.post(receipt_path + "/verify", json=receipt).json()["valid"]
    assert transforms.candidates(b"\xff binary\r\n") == []
    assert transforms.candidates(b"Public\r\nWindows\rtext") == [
        (("crlf-to-lf",), b"Public\nWindows\rtext")
    ]


def test_existing_0009_keeps_v5_policy_and_scan_history_on_upgrade(system, client, login):
    _, db, _, cfg = system
    command.downgrade(cfg, "0009")
    source = source_sample()
    add(system, "Asset registered before v6", source)
    use_rule_set(system, RULE_SET_V5)
    login(client)
    policy = client.get("/api/v1/policies/active").json()
    payload = b32encode(source)
    before = transfer(client, payload)
    assert before["state"] == "ALLOWED"
    with db.transaction() as session:
        assert session.scalar(text("SELECT version_num FROM alembic_version")) == "0009"
    command.upgrade(cfg, "head")
    assert client.get("/api/v1/policies/active").json() == policy
    scan = before["scan"]
    assert client.get(f"/api/v1/scans/{scan['id']}").json() == scan
    use_rule_set(system, RULE_SET_V6)
    assert release(client, before["id"]).status_code == 409
    assert transfer(client, payload)["reason"] == "DECODED_EXACT_PROTECTED_FILE"


def test_hex_and_base32_require_canonical_whole_input():
    for size in range(24, 30):  # Includes each padding count and a complete unpadded group.
        raw = bytes(range(size))
        assert transforms.candidates(raw.hex().encode()) == [(("hex",), raw)]
        assert transforms.candidates(raw.hex().upper().encode()) == [(("hex",), raw)]
        assert transforms.candidates(b32encode(raw)) == [(("base32",), raw)]

    raw = bytes(range(24))
    hex_text, base32 = raw.hex().encode(), b32encode(raw)
    invalid = (
        hex_text[:-1], b"0x" + hex_text, b" " + hex_text, hex_text + b"\n",
        b"Ff" * 24, bytes(range(23)).hex().encode(), b32encode(bytes(range(23))),
        base32.lower(), base32.rstrip(b"="), base32 + b"=", base32[:-2] + b"B=",
        b"0" + base32[1:], b"=" + base32[1:], b"ignored " + base32,
        b"ABCD2345" * 8,
    )
    assert all(transforms.candidates(value) == [] for value in invalid)


def test_decoded_exact_canary_and_original_evidence(system, start, credentials, configured):
    env = start(receipt_key_file=configured.receipt_key_file)
    source = source_sample()
    add_canary(system)
    use_rule_set(system, RULE_SET_V6, block_enabled=False)
    admin = env.signed_in("admin", credentials[0])
    for kind, payload in (("hex", source.hex().encode()), ("base32", b32encode(source))):
        item = transfer(admin, payload)
        assert item["reason"] == "DECODED_EXACT_PROTECTED_FILE" and item["state"] == "BLOCKED"
        assert item["scan"]["detection"]["manifest"] == fingerprint_bytes(payload).manifest.to_dict()
        assert any(p.get("transform") == {"steps": [kind], "transformed_size": len(source)}
                   for p in item["scan"]["detection"]["profiles"])
        receipt_path = f"/api/v1/transfers/{item['id']}/receipt"
        receipt = admin.get(receipt_path).json()
        assert receipt["payload"]["file_sha256"] == item["file_sha256"]
        assert admin.post(receipt_path + "/verify", json=receipt).json()["valid"]
        assert release(admin, item["id"]).status_code == 409
    canary = transfer(admin, b32encode(synthetic_decoy()))
    assert canary["reason"] == "CANARY_TOKEN_MATCHED"
    assert any(p.get("transform") and p["profile_id"] == "rs-canary-v1"
               for p in canary["scan"]["detection"]["profiles"])


def test_benign_lookalikes_and_nested_encoding_do_not_gain_evidence(system, client, login):
    source = source_sample()
    add(system, "Source", source)
    ambiguous = b"ABCD2345" * 8
    add(system, "Only one interpretation matches", unhexlify(ambiguous))
    use_rule_set(system, RULE_SET_V6)
    login(client)
    for payload in (
        ambiguous, b"ABCDEF0123456789" * 5, b"PUBLICRADIOBULLETINFOREVERYONE234" * 2,
        source.hex().encode() + b"\n", b32encode(source).lower(), b32encode(source).hex().encode(),
        utf16(source.decode()).hex().encode(),
    ):
        item = transfer(client, payload)
        assert item["state"] == "ALLOWED"
        assert not any(p.get("transform") for p in item["scan"]["detection"]["profiles"])


def test_decoded_partial_threshold_and_shared_limits(system, client, login, monkeypatch):
    shared = b"#" * 1024
    add(system, "Fixed-block boundary", shared + b"\nProtected suffix.")
    use_rule_set(system, RULE_SET_V6, threshold=1025, cdc_threshold=10485760, winnowing_threshold=2097152)
    login(client)
    raw = shared + b"\nOther suffix."
    payload = b32encode(raw)
    assert transfer(client, payload)["state"] == "ALLOWED"
    use_rule_set(system, RULE_SET_V6, threshold=1024)
    monkeypatch.setattr(transforms, "MAX_TRANSFORM_BYTES", len(raw))
    assert transfer(client, payload)["reason"] == "DECODED_BLOCK_THRESHOLD_MET"
    monkeypatch.setattr(transforms, "MAX_TRANSFORM_BYTES", len(raw) - 1)
    bad = transfer(client, payload)
    assert (bad["state"], bad["reason"]) == ("ERROR", "DECODING_LIMIT")
    assert release(client, bad["id"]).status_code == 409
    monkeypatch.setattr(transforms, "MAX_TRANSFORM_BYTES", len(raw))
    monkeypatch.setattr(transforms, "MAX_EVIDENCE_ITEMS", 0)
    assert transfer(client, payload)["reason"] == "DECODING_LIMIT"
    monkeypatch.setattr(transforms, "MAX_EVIDENCE_ITEMS", 25_000)
    monkeypatch.setattr(transforms, "LOOKUP_ROWS_PER_KIND", 0)
    assert transfer(client, payload)["reason"] == "DECODING_LIMIT"
