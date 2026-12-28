"""Base64 inside other content and what it yields, and pictures that nothing reads."""
from base64 import b64encode, urlsafe_b64encode
from dataclasses import replace
from gzip import compress
from hashlib import sha512
from io import BytesIO
import json
from random import Random
from uuid import UUID
from zipfile import ZIP_DEFLATED, ZipFile
import zlib

import pytest

from app import enterprise_inspect
from app.canaries import SYNTHETIC_TOKEN

from .rescan_support import add_canary
from .test_enterprise_transforms import SOURCE, enterprise_client, policy  # noqa: F401
from .test_gateway import release, submit
from .test_profiles import add
from .test_source_fingerprints import ORIGINAL, RENAMED, index

BINARY = Random(8).randbytes(700)
LARGE = Random(9).randbytes(9000)
PNG = b"\x89PNG\r\n\x1a\n" + Random(1).randbytes(300)
JPEG = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + Random(2).randbytes(900)


@pytest.fixture
def client(system, enterprise_client):  # noqa: F811
    for name, data in (("Text", SOURCE), ("Binary", BINARY), ("Large", LARGE)):
        add(system, name, data)
    assert policy(enterprise_client).status_code == 201
    return enterprise_client


def zip_bytes(entries):
    """Compressed, so that the search of the original upload does not see the text of a member."""
    output = BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for name, contents in entries:
            archive.writestr(name, contents)
    return output.getvalue()


def member(data):
    return zip_bytes([("a.txt", data)])


def verdict(client, data, name="note.txt"):
    item = submit(client, data, filename=name).json()
    return item["state"], item["reason"]


NESTED = {
    "gzip in base64": b64encode(compress(SOURCE, mtime=0)),
    "gzip in unpadded base64 after a label": b"data: " + b64encode(compress(SOURCE, mtime=0)).rstrip(b"=") + b" end",
    "zip in base64": b64encode(member(SOURCE)),
    "hex in base64": b64encode(SOURCE.hex().encode() + b"\n"),
    "utf-16 in base64": b64encode(b"\xff\xfe" + SOURCE.decode().encode("utf-16-le")),
    "crlf text in base64": b64encode(SOURCE.replace(b"\n", b"\r\n")),
    "gzip in base64 in base64": b64encode(b64encode(compress(SOURCE, mtime=0))),
    "gzip in base64 in json": json.dumps({"a": b64encode(compress(SOURCE, mtime=0)).decode()}).encode(),
}
INSIDE = {
    "base64 text": b64encode(SOURCE), "wrapped base64": b"\n".join(b64encode(SOURCE)[n:n + 64] for n in range(0, 400, 64)),
    "url-safe small binary": urlsafe_b64encode(BINARY), "large binary": b64encode(LARGE), "unpadded": b64encode(BINARY).rstrip(b"="),
    "twice": b64encode(b64encode(SOURCE)), "in json": json.dumps({"x": b64encode(BINARY).decode()}).encode(),
}


@pytest.mark.parametrize("name", NESTED)
def test_what_base64_yields_is_opened(client, name):
    state, reason = verdict(client, NESTED[name])
    assert state == "BLOCKED" and reason.startswith("INSPECTION_")


@pytest.mark.parametrize("name", INSIDE)
def test_base64_inside_other_content_is_decoded_and_matched(client, name):
    for data, filename in ((member(INSIDE[name]), "a.zip"), (compress(INSIDE[name], mtime=0), "a.gz")):
        state, reason = verdict(client, data, filename)
        assert state == "BLOCKED" and reason.startswith("INSPECTION_")


def test_the_evidence_of_a_decoded_piece_names_its_place(client):
    item = submit(client, member(b"label " + b64encode(BINARY)), filename="a.zip").json()
    evidence = next(p for p in item["scan"]["detection"]["profiles"] if p.get("view") and p["view"]["transform_id"] == "rs-base64-v1")
    view = evidence["view"]
    assert (view["size"], view["depth"], view["parent_span"]) == (700, 2, [6, 6 + len(b64encode(BINARY))])
    assert len(view["path"]) == 3 and view["path"][-1] == view["id"] and view["path"][1] == view["parent_id"]
    assert evidence["matches"][0]["intervals"] == [[0, 700]]


def test_canaries_in_nested_base64_are_found(system, client):
    add_canary(system, SYNTHETIC_TOKEN, synthetic=False)
    token = SYNTHETIC_TOKEN.encode()
    broken = b"\xfe" + token[:14] + b" " + token[14:] + b" and more words"
    for data, name in ((b64encode(compress(token, mtime=0)), "a.txt"), (member(b64encode(b"\xfe\xfe" + token + b" tail")), "a.zip"),
                       (member(b64encode(broken)), "a.zip")):
        assert verdict(client, data, name) == ("BLOCKED", "CANARY_TOKEN_MATCHED")


def test_nested_base64_stays_inside_the_same_budgets(client, monkeypatch):
    deep = b64encode(compress(compress(compress(compress(compress(SOURCE, mtime=0), mtime=0), mtime=0), mtime=0), mtime=0))
    assert verdict(client, deep) == ("ERROR", "INSPECTION_EXHAUSTED")
    layered = SOURCE
    for _ in range(6):
        layered = b64encode(layered)
    assert verdict(client, member(layered), "a.zip") == ("ERROR", "INSPECTION_EXHAUSTED")
    clean = member(b64encode(Random(4).randbytes(600)))
    assert verdict(client, clean, "a.zip")[0] == "ALLOWED"
    for name, value in (("derived_bytes", 900), ("work", 6000)):
        with monkeypatch.context() as patch:
            patch.setattr(enterprise_inspect, "LIMITS", replace(enterprise_inspect.LIMITS, **{name: value}))
            assert verdict(client, clean, "a.zip") == ("ERROR", "INSPECTION_EXHAUSTED")
    assert verdict(client, b64encode(compress(SOURCE, mtime=0)[:-6])) in (("ERROR", "INSPECTION_MALFORMED"), ("ERROR", "INSPECTION_EXHAUSTED"))


def identifiers(count, seed=3):
    rng = Random(seed)
    return [str(UUID(int=rng.getrandbits(128), version=4)) for _ in range(count)]


def test_many_identifiers_and_integrity_values_are_not_held(client):
    listed = "\n".join(identifiers(6000)).encode()
    locks = json.dumps({f"package-{n}": "sha512-" + b64encode(sha512(str(n).encode()).digest()).decode() for n in range(2500)}).encode()
    tokens = "\n".join(".".join(urlsafe_b64encode(part.encode()).rstrip(b"=").decode() for part in (
        '{"alg":"HS256","typ":"JWT","kid":"1"}', f'{{"sub":"{name}","name":"Synthetic person"}}')) for name in identifiers(400)).encode()
    for data in (listed, listed.replace(b"\n", b"\r\n"), locks, tokens):
        assert verdict(client, data)[0] == "ALLOWED"
    assert verdict(client, zip_bytes([("ids.txt", listed[:100_000])]), "a.zip")[0] == "ALLOWED"


@pytest.mark.parametrize("head", [b"\x1f\x8b\x07", b"\x1f\x8b\x08\xff", b"\xff\xfe\x00\xd8", b"\xfe\xff\xdc\x00"])
def test_a_digest_that_starts_like_a_container_is_not_held(client, head):
    digest = head + b"\xc1" * (64 - len(head))
    assert verdict(client, b'{"integrity": "sha512-' + b64encode(digest) + b'"}')[0] == "ALLOWED"
    assert verdict(client, member(b'{"integrity": "sha512-' + b64encode(digest) + b'"}'), "a.zip")[0] == "ALLOWED"


def test_a_png_without_a_parser_is_held(client):
    page = b'<img src="data:image/png;base64,' + b64encode(PNG) + b'">'
    for data, name in ((PNG, "scan.png"), (PNG, "scan.bin"), (b"words", "scan.PNG"), (member(PNG), "a.zip"), (page, "a.html")):
        assert verdict(client, data, name) == ("ERROR", "INSPECTION_UNSUPPORTED")


def pictures(item):
    return [p["uninspected_images"] for p in item["scan"]["detection"]["profiles"] if "uninspected_images" in p]


def test_other_pictures_are_matched_by_bytes_allowed_and_counted(system, client):
    page = b'<img src="data:image/jpeg;base64,' + b64encode(JPEG) + b'">'
    other = b"GIF89a" + Random(6).randbytes(500)
    for data, name, count in ((JPEG, "a.jpg", 1), (page * 3, "a.html", 1), (member(page + b64encode(other)), "a.zip", 2),
                              (zip_bytes([("a.jpg", JPEG), ("b.gif", other)]), "a.zip", 2)):
        item = submit(client, data, filename=name).json()
        assert item["state"] == "ALLOWED" and pictures(item) == [count]
        assert client.get(f"/api/v1/scans/{item['scan']['id']}").json()["detection"] == item["scan"]["detection"]
        assert release(client, item["id"]).content == data
    assert pictures(submit(client, b"BM is a word and GIF89 is not a picture").json()) == []
    add(system, "Picture", JPEG)
    item = submit(client, member(page), filename="a.zip").json()
    assert item["state"] == "BLOCKED" and pictures(item) == [1]


def test_source_inside_base64_is_compared_and_an_embedded_value_does_not_have_to_be_source(system, enterprise_client):  # noqa: F811
    client = enterprise_client
    item = add(system, "Program", ORIGINAL)
    assert index(client, item, ORIGINAL).json()["added"]
    assert policy(client, "rs-policy-v8").status_code == 201
    for data, name in ((b64encode(RENAMED), "a.txt"), (member(b64encode(RENAMED)), "a.zip")):
        assert verdict(client, data, name) == ("BLOCKED", "SOURCE_FINGERPRINT_MATCH")
    icon = b"<svg>" + b"<path/>\r\n" * 20 + b"</svg>"
    program = b'ICON = "' + b64encode(icon) + b'"\nDATA = "' + b64encode(zlib.compress(icon)) + b'"\n'
    assert verdict(client, program, "icon.py")[0] == "ALLOWED"
    assert verdict(client, program + RENAMED, "icon.py") == ("BLOCKED", "SOURCE_FINGERPRINT_MATCH")
    assert verdict(client, program + b"def broken(:\n", "icon.py")[0] == "ERROR"
