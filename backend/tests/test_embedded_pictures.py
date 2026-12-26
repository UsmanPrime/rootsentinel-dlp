"""An image found by the Base64 decoder gets the verdict of the same image uploaded directly under the same configuration."""
from base64 import b64encode
from hashlib import sha256
from random import Random
import struct
from uuid import uuid4
import zlib

import pytest

from app import tenant_inspection
from app.enterprise_jobs import Organization, TenantAsset
from app.errors import Indeterminate

NOISE = Random(5).randbytes


def png(side=12):
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    rows = b"".join(b"\0" + NOISE(side * 3) for _ in range(side))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def bmp(size=600):
    return b"BM" + (size).to_bytes(4, "little") + NOISE(size - 6)


OPAQUE = {"jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + NOISE(900), "gif": b"GIF89a" + NOISE(900), "bmp": bmp(),
          "webp": b"RIFF" + (900).to_bytes(4, "little") + b"WEBPVP8 " + NOISE(900), "tiff": b"II*\x00" + NOISE(900),
          "large-jpeg": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00" + NOISE(9000)}
READ = {"png": png(), "pdf": b"%PDF-1.7 synthetic " + NOISE(300), "docx": b"PK\x03\x04" + NOISE(300)}


class Parser:
    """Stands in for the qualified parser. It reads one text from every document."""

    def __init__(self, text=b"Synthetic text in a picture", fail=False):
        self.text, self.fail = text, fail

    def extract(self, _kind, _data):
        if self.fail:
            raise Indeterminate("DOCUMENT_UNAVAILABLE")
        return self.text


@pytest.fixture
def inspect(system):
    db, tenant = system[1], str(uuid4())

    def protect(raw):
        with db.transaction() as s:
            s.add(TenantAsset(tenant_id=tenant, id=str(uuid4()), label="Synthetic", size=len(raw), sha256=sha256(raw).hexdigest(),
                              merkle_root="0" * 64))

    with db.transaction() as s:
        s.add(Organization(id=tenant, name="Synthetic"))
    protect(b"Unrelated protected synthetic content")

    def run(data, parser=None):
        with db.transaction() as s:
            return tenant_inspection.inspect_tenant(s, tenant, data, document_extractor=parser)

    run.protect = protect
    return run


def embedded(raw, count=1):
    tag = b'<img alt="logo" src="data:image/any;base64,' + b64encode(raw) + b'">'
    return b"<!doctype html><p>Synthetic page</p>" + tag * count


@pytest.mark.parametrize("parser", [None, Parser(), Parser(fail=True)], ids=["none", "working", "failing"])
@pytest.mark.parametrize("name", [*OPAQUE, *READ])
def test_embedded_and_direct_images_get_the_same_verdict(inspect, name, parser):
    raw = (OPAQUE | READ)[name]
    direct, inside = inspect(raw, parser), inspect(embedded(raw), parser)
    assert (inside.decision, inside.uninspected_images) == (direct.decision, direct.uninspected_images)
    if name in OPAQUE:
        assert (direct.decision, direct.uninspected_images) == ("ALLOW", 1)
    elif parser is None or parser.fail or name == "docx":  # these DOCX bytes are damaged, so no parser gets them
        assert direct.decision == "INDETERMINATE"
    else:
        assert (direct.decision, direct.uninspected_images) == ("ALLOW", 0)


@pytest.mark.parametrize("name", OPAQUE)
def test_the_decoded_bytes_of_a_picture_are_still_matched(inspect, name):
    inspect.protect(OPAQUE[name])
    for data in (OPAQUE[name], embedded(OPAQUE[name])):
        found = inspect(data)
        assert found.decision == "BLOCK" and found.uninspected_images == 1


def test_text_read_from_an_embedded_png_is_matched(inspect):
    inspect.protect(b"Synthetic protected text in a picture")
    for data in (READ["png"], embedded(READ["png"])):
        assert inspect(data, Parser(b"Synthetic protected text in a picture")).decision == "BLOCK"


def test_each_different_picture_is_counted_once_and_text_is_not_a_picture(inspect):
    page = embedded(OPAQUE["jpeg"], 3) + embedded(OPAQUE["gif"])
    assert inspect(page).uninspected_images == 2
    assert inspect(b"BM is a word, GIF89 is not a picture and II* is text").uninspected_images == 0
