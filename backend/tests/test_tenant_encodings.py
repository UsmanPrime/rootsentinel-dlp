"""Structured inspection of the tenant service: whole-file encodings with and without a final line break."""
from base64 import b32encode, b64encode
from hashlib import sha256
from uuid import uuid4

import pytest

from app import enterprise_inspect, tenant_inspection
from app.canaries import token_hash
from app.enterprise_jobs import Organization, TenantAsset
from app.tenant_indicators import TenantIndicator

from .test_embedded_pictures import inspect  # noqa: F401
from .test_short_encodings import CODES, CONTENT, DAMAGED, FORMS, LONG, ORDINARY, SHORT, TOKEN, archived, filled, in_lines

SOURCE = b"Private synthetic calibration note for a tenant.\n" * 5


@pytest.mark.parametrize("end", [b"", b"\n", b"\r\n"], ids=["none", "lf", "crlf"])
@pytest.mark.parametrize("encode", [lambda raw: raw.hex().encode(), b32encode, b64encode, lambda raw: b64encode(raw.hex().encode() + b"\n")],
                         ids=["hex", "base32", "base64", "hex-in-base64"])
def test_a_final_line_break_does_not_hide_protected_content(inspect, encode, end):  # noqa: F811
    inspect.protect(SOURCE)
    assert inspect(encode(SOURCE) + end).decision == "BLOCK"


@pytest.mark.parametrize("end", [b"", b"\n", b"\r\n"], ids=["none", "lf", "crlf"])
def test_base64_with_wrong_padding_bits_is_held_with_any_line_ending(inspect, end):  # noqa: F811
    text = b64encode(b"Public synthetic words, thirty-one.")
    assert text.endswith(b"=") and not text.endswith(b"==")
    assert inspect(text + end).decision == "ALLOW"
    damaged = text[:-2] + bytes([text[-2] + 1]) + b"="
    assert inspect(damaged + end).decision == "INDETERMINATE"


def test_long_lines_of_hex_are_decoded(inspect):  # noqa: F811
    inspect.protect(SOURCE)
    encoded = SOURCE.hex().encode()
    assert inspect(b"\n".join(encoded[n:n + 300] for n in range(0, len(encoded), 300))).decision == "BLOCK"


@pytest.fixture
def values(system):
    """Inspect with a canary, a short and a long protected file in the registry."""
    db, tenant = system[1], str(uuid4())
    with db.transaction() as s:
        s.add(Organization(id=tenant, name="Synthetic"))
        s.flush()
        for raw in (TOKEN, SHORT, LONG, b"Synthetic text of 32 characters."):
            asset = str(uuid4())
            s.add(TenantAsset(tenant_id=tenant, id=asset, label="Synthetic", size=len(raw), sha256=sha256(raw).hexdigest(), merkle_root="0" * 64))
            if raw == TOKEN:
                s.flush()
                s.add(TenantIndicator(tenant_id=tenant, asset_id=asset, kind="CANARY", digest=token_hash(TOKEN)))

    def run(data):
        with db.transaction() as s:
            return tenant_inspection.inspect_tenant(s, tenant, data)
    return run


def test_every_encoded_canary_is_blocked(values):
    decisions = {name: values(data).decision for name, data in CONTENT.items()}
    missed = {name: decision for name, decision in decisions.items()
              if decision != ("INDETERMINATE" if name.removeprefix("zip/") in DAMAGED else "BLOCK")}
    assert not missed, f"{len(missed)} of {len(CONTENT)}: {missed}"


def test_protected_content_is_found_in_a_value_inside_other_text(values):
    missed = [(code, len(raw), form) for code, encode in CODES.items() for raw in (SHORT, LONG)
              for form in ("label", "label-crlf", "quoted", "long-text", "utf16", "among-hashes")
              if values(FORMS[form](encode(raw))).decision != "BLOCK"]
    missed += [(code, "wrapped") for code, encode in CODES.items()
               if values(b"Attachment:\r\n" + in_lines(encode(LONG), 76, b"\r\n") + b"\r\nEnd of the note.\r\n").decision != "BLOCK"]
    if values(b"data " + archived(LONG).hex().encode() + b" end\n").decision != "BLOCK":
        missed.append("archive")
    assert not missed


def test_the_view_of_a_value_is_in_the_lineage(values):
    result = values(FORMS["label"](TOKEN.hex().encode()))
    assert result.view_lineage[0]["transform"] is None and result.view_lineage[-1]["id"] == result.view_id


HELD = {("secret-codes", 40_000), ("secret-codes", 1_040_000), ("sequence", 1_040_000)}  # the Base64 step reaches its evidence limit


@pytest.mark.parametrize("name,size", [(name, size) for name in ORDINARY for size in (40_000, 1_040_000) if (name, size) not in HELD])
def test_ordinary_files_with_many_values_are_allowed(values, monkeypatch, name, size):
    monkeypatch.setattr(enterprise_inspect, "WALL_SECONDS", 60.0)  # this is about the budgets, not about the machine
    assert values(filled(ORDINARY[name], size)).decision == "ALLOW"
