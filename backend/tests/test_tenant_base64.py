"""Structured tenant inspection decodes Base64 wherever the rs-policy-v4 decoder finds it, inside its budgets."""
from base64 import b64encode, encodebytes, urlsafe_b64encode
from hashlib import sha256
import json
from random import Random
from uuid import uuid4

import pytest

from app import tenant_inspection
from app.content_views import Inspection, Limits
from app.enterprise_jobs import Organization, TenantAsset
from app.errors import Indeterminate

SECRET = b"Private synthetic text for registry matching, line %d.\n" * 3 % (1, 2, 3)
BINARY = Random(41).randbytes(301)


@pytest.fixture
def inspect(system):
    db, tenant = system[1], str(uuid4())
    with db.transaction() as s:
        s.add(Organization(id=tenant, name="Synthetic"))
        s.flush()
        for raw in (SECRET, BINARY):
            s.add(TenantAsset(tenant_id=tenant, id=str(uuid4()), label="Synthetic", size=len(raw),
                              sha256=sha256(raw).hexdigest(), merkle_root="0" * 64))

    def run(data):
        with db.transaction() as s:
            return tenant_inspection.inspect_tenant(s, tenant, data)

    return run


def encodings(raw):
    plain = b64encode(raw)
    return {
        "whole": plain,
        "wrapped": encodebytes(raw),
        "wrapped-crlf": encodebytes(raw).replace(b"\n", b"\r\n"),
        "embedded": b'{"attachment": "' + plain + b'", "note": "synthetic"}',
        "embedded-wrapped": b"Synthetic header\n\n" + encodebytes(raw) + b"\nSynthetic footer\n",
        "url-safe": urlsafe_b64encode(raw),
        "url-safe-unpadded": b"https://example.test/?d=" + urlsafe_b64encode(raw).rstrip(b"="),
        "glued": b"x" + plain.rstrip(b"="),
        "json-escaped": json.dumps(plain.decode()).replace("/", "\\/").replace("+", "\\u002B").encode(),
        "twice": b"value=" + b64encode(b"inner " + plain + b" end"),
        "after-text": b"Synthetic text " * 40 + plain,
    }


def test_every_base64_form_of_a_protected_file_is_blocked(inspect):
    for raw in (SECRET, BINARY):
        for name, data in encodings(raw).items():
            result = inspect(data)
            assert result.decision == "BLOCK", name
            assert result.view_lineage[0]["transform"] is None and result.view_lineage[-1]["id"] == result.view_id


def test_ordinary_files_with_many_long_identifiers_stay_within_the_budget(inspect):
    names = "\n".join(f"def test_synthetic_identifier_number_{n}_is_not_encoded(): pass" for n in range(300))
    hashes = "\n".join(sha256(bytes([n])).hexdigest() + "  file" for n in range(200))
    for text in (names, hashes, "\n".join(f"src/synthetic/components/feature{n}/index" for n in range(300))):
        assert inspect(text.encode()).decision == "ALLOW"
    assert inspect((names + "\n").encode() + b64encode(BINARY)).decision == "BLOCK"


def test_exhausted_or_noncanonical_input_is_held_and_never_allowed(inspect, monkeypatch):
    assert inspect(b64encode(b"Synthetic text of 34 bytes length.")[:-3] + b"h==").decision == "INDETERMINATE"
    assert inspect(b"data: " + b64encode(b"%PDF-1.7 synthetic embedded document")).decision == "INDETERMINATE"
    deep = SECRET
    for _ in range(6):
        deep = b"layer " + b64encode(deep)
    assert inspect(deep).decision == "INDETERMINATE"
    monkeypatch.setattr(tenant_inspection, "LIMITS", Limits(derived_bytes=64, depth=4, objects=96, work=1 << 20, evidence=4096))
    assert inspect(b"note " + b64encode(SECRET)).decision == "INDETERMINATE"


def test_decoding_work_is_charged_before_it_is_done(monkeypatch):
    data = b"note " + b64encode(SECRET)
    inspection = Inspection(data, Limits(derived_bytes=1 << 20, depth=4, objects=96, work=3 * len(data), evidence=4096))
    monkeypatch.setattr(tenant_inspection, "variants", lambda _run: pytest.fail("decoded before the charge"))
    with pytest.raises(Indeterminate, match="EXHAUSTED"):
        tenant_inspection.derive_base64(inspection, inspection.root, pooled={})
