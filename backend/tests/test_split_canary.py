"""A canary token with one separator in it: at every position, with every separator, alone and inside other content."""
from base64 import b32encode, b64encode
from gzip import compress

import pytest

from app import enterprise_inspect, scans
from app.canaries import SYNTHETIC_TOKEN

from .rescan_support import add_canary
from .test_document_files import Direct
from .test_document_worker import docx
from .test_enterprise_transforms import enterprise_client, policy  # noqa: F401
from .test_short_encodings import archived, scan, unlimited  # noqa: F401
from .test_tenant_encodings import values  # noqa: F401

TOKEN = SYNTHETIC_TOKEN.encode()
SEPARATORS = {"space": b" ", "lf": b"\n", "crlf": b"\r\n", "tab": b"\t"}
SPLITS = {f"{position}-{name}": TOKEN[:position] + separator + TOKEN[position:]
          for position in range(1, len(TOKEN)) for name, separator in SEPARATORS.items()}
FORMS = {
    "alone": lambda raw: raw, "text": lambda raw: b"Reference " + raw + b" as agreed.\n", "glued": lambda raw: b"XRSC" + raw + b"ABC\n",
    "twice": lambda raw: b"RSC1-ABC " + raw + b"\n",
    "hex": lambda raw: raw.hex().encode(), "hex-label": lambda raw: b"token: " + raw.hex().encode() + b" stored\n",
    "hex-glued": lambda raw: b"value f" + raw.hex().encode() + b" stored\n",
    "base32": b32encode, "base32-label": lambda raw: b"token: " + b32encode(raw) + b" stored\n",
    "base32-glued": lambda raw: b"tag A" + b32encode(raw).rstrip(b"=") + b" stored\n",
    "base64": b64encode, "base64-label": lambda raw: b"token: " + b64encode(raw) + b" stored\n",
    "base64-twice": lambda raw: b64encode(b"inner " + b64encode(raw) + b" end"),
    "gzip": lambda raw: compress(raw, mtime=0), "zip": archived, "zip-base64": lambda raw: archived(b"token: " + b64encode(raw) + b" stored\n"),
}


def missed(decide):
    return [f"{form}/{split}" for form, wrap in FORMS.items() for split, raw in SPLITS.items() if decide(wrap(raw)) != "BLOCK"]


def test_a_canary_split_at_any_position_is_blocked(system, enterprise_client, unlimited):  # noqa: F811
    add_canary(system, TOKEN, synthetic=False)
    assert policy(enterprise_client).status_code == 201
    found = missed(lambda data: "BLOCK" if scan(enterprise_client, data)["reason"] == "CANARY_TOKEN_MATCHED" else "")
    assert not found, f"{len(found)} of {len(FORMS) * len(SPLITS)}: {found[:40]}"


def test_a_canary_split_at_any_position_is_blocked_by_structured_inspection(values):  # noqa: F811
    found = missed(lambda data: values(data).decision)
    assert not found, f"{len(found)} of {len(FORMS) * len(SPLITS)}: {found[:40]}"


def test_a_canary_split_in_a_word_file_is_blocked(system, enterprise_client, unlimited, monkeypatch):  # noqa: F811
    """Two paragraphs, a tab, and a space between two pieces of text."""
    evaluate = enterprise_inspect.evaluate
    monkeypatch.setattr(scans.enterprise_inspect, "evaluate", lambda *a, **k: evaluate(*a, **k | {"document_extractor": Direct()}))
    add_canary(system, TOKEN, synthetic=False)
    assert policy(enterprise_client).status_code == 201
    joins = {"paragraph": "</w:t></w:r></w:p><w:p><w:r><w:t>", "tab": "</w:t><w:tab/><w:t>", "space": ' </w:t></w:r><w:r><w:t xml:space="preserve">'}
    for position in range(1, len(TOKEN)):
        for name, join in joins.items():
            text = SYNTHETIC_TOKEN[:position] + join + SYNTHETIC_TOKEN[position:]
            body = f'<w:p><w:r><w:t xml:space="preserve">Reference {text}</w:t></w:r></w:p>'
            assert scan(enterprise_client, docx(body), "note.docx")["reason"] == "CANARY_TOKEN_MATCHED", (position, name)


def test_the_place_of_a_split_canary_is_reported_with_its_separator():
    for split, raw in SPLITS.items():
        found = enterprise_inspect._repaired_candidates(b"Reference " + raw + b"ABC", lambda **_: None)
        assert found == {TOKEN: [(10, 10 + len(raw))]}, split


@pytest.mark.parametrize("data", [TOKEN, TOKEN[:9] + b"  " + TOKEN[9:], TOKEN[:9] + b"\n\n" + TOKEN[9:], TOKEN[:9] + b"-" + TOKEN[9:],
                                  TOKEN[:9] + b" " + TOKEN[9:-1], TOKEN[:3] + b" " + TOKEN[3:9] + b" " + TOKEN[9:]])
def test_only_one_separator_is_repaired(data):
    assert not enterprise_inspect._repaired_candidates(data, lambda **_: None)
