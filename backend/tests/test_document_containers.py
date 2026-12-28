"""Bytes that a document file can carry outside its content: after its end, between its objects and in its container."""
from io import BytesIO
import struct
import subprocess
import time
import zipfile
import zlib

import pytest

from app import document_worker
from app.document_worker import extract
from app.errors import Indeterminate

from .test_document_files import EXPECTED, FILES, FORM, PAGE, SECRET, make_pdf, pdf, read, repack, stream

HIDDEN = SECRET.encode()
PNG_FILE = (FILES / "scanned.png").read_bytes()


def held(kind, data, reason="DOCUMENT_(UNSUPPORTED|MALFORMED)"):
    with pytest.raises(Indeterminate, match=reason):
        extract(kind, data)


def between(data, extra, marker=b"4 0 obj"):
    """Insert bytes in front of an object and keep every offset correct."""
    at = data.index(marker)
    start = data.index(b"xref\n0")
    head, table, tail = data[:at] + extra + data[at:start], data[start:data.index(b"trailer")], data[data.index(b"trailer"):]
    lines = table.split(b"\n")
    lines[3:] = [b"%010d" % (int(line[:10]) + (len(extra) if int(line[:10]) >= at else 0)) + line[10:] if line else line for line in lines[3:]]
    return head + b"\n".join(lines) + tail.replace(b"startxref\n%d" % start, b"startxref\n%d" % (start + len(extra)))


@pdf
@pytest.mark.parametrize("extra", [HIDDEN, b"\n" + HIDDEN + b"\n", b"\0" * 9 + HIDDEN, b"\n% " + HIDDEN, b"PK\x03\x04",
                                   b"\n9 0 obj\n(" + HIDDEN + b")\nendobj\n"])
def test_content_after_the_end_of_a_pdf_is_held(extra):
    assert extract("pdf", make_pdf() + b"\r\n \n")
    held("pdf", make_pdf() + extra)
    held("pdf", read("pdfkit.pdf") + extra)


@pdf
@pytest.mark.parametrize("extra", [HIDDEN + b"\n", b"(" + HIDDEN + b")\n", b"\x1f\x8b\x08\x00\n", b"<< /A (" + HIDDEN + b") >>\n",
                                   b"%\x93\x94 " + HIDDEN + b"\n", b"startxref\n0\n" + HIDDEN + b"\n"])
def test_content_between_pdf_objects_is_held(extra):
    assert extract("pdf", between(make_pdf(), b"\n \r\n"))
    held("pdf", between(make_pdf(), extra))


@pdf
def test_content_inside_a_pdf_object_but_outside_its_value_is_held():
    font = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    held("pdf", make_pdf(font=font + b" (" + HIDDEN + b")"))
    held("pdf", make_pdf(font=font + b" " + HIDDEN))
    held("pdf", make_pdf(extra=[stream(b"1 0 0 rg", FORM) + b"\n(" + HIDDEN + b")"]))
    held("pdf", make_pdf(extra=[stream(b"1 0 0 rg", FORM).replace(b"\nendstream", b"\n" + HIDDEN + b"\nendstream")]))
    data = make_pdf()
    held("pdf", data.replace(b">>\nstartxref", b">>\n(" + HIDDEN + b")\nstartxref"))
    held("pdf", data.replace(b"trailer\n", HIDDEN + b"\ntrailer\n"))


@pdf
def test_readable_comments_between_and_inside_pdf_objects_are_reported():
    font = b"<< /Type /Font % " + HIDDEN + b"\n /Subtype /Type1 /BaseFont /Helvetica >>"
    data = make_pdf()
    for altered in (between(data, b"% " + HIDDEN + b"\n"), make_pdf(font=font),
                    between(data, b"%" + HIDDEN + b"\r\n"),
                    data.replace(b">>\nstartxref", b"/Extra (" + HIDDEN + b") >>\nstartxref"),
                    data.replace(b">>\nstartxref", b"/ID [(" + HIDDEN + b") (a)] >>\nstartxref")):
        assert SECRET in extract("pdf", altered).decode().split("\0")[1]


@pdf
def test_bytes_after_the_end_of_a_compressed_pdf_stream_are_held():
    packed = zlib.compress(b"1 0 0 rg")
    for data, accepted in ((packed, True), (packed + b"\r\n", True), (packed + HIDDEN, False), (packed[:-3], False)):
        document = make_pdf(extra=[stream(data, FORM + b" /Filter /FlateDecode")])
        if accepted:
            assert extract("pdf", document)
        else:
            held("pdf", document)
    held("pdf", make_pdf(extra=[stream(b"312030203020726720>" + HIDDEN, FORM + b" /Filter /ASCIIHexDecode")]))


@pdf
def test_nested_parentheses_do_not_hide_a_comment_and_do_not_take_long():
    deep = b"(a (b (c (d) % no comment) \\) ) ) Tj % " + HIDDEN + b"\n"
    more = extract("pdf", make_pdf(content=PAGE + b"BT /F1 12 Tf " + deep + b" ET")).decode().split("\0")[1]
    assert SECRET in more and "no comment" not in more
    started = time.perf_counter()
    for content in (b"(" * 60_000, b"((" + b"\\(" * 60_000, b"<" * 60_000, b"(" + b"(a)" * 20_000):
        held("pdf", make_pdf(content=PAGE + content), "DOCUMENT_")
    data = make_pdf(extra=[stream(b"<?xpacket" * 25_000, b"/Type /Metadata /Subtype /XML")], catalog=b"/Metadata 6 0 R")
    try:
        extract("pdf", data)
    except Indeterminate:
        pass
    assert time.perf_counter() - started < 8


@pdf
@pytest.mark.parametrize("name", [name for name in EXPECTED if name.endswith(".pdf")])
def test_an_ordinary_pdf_is_still_read(name):
    assert extract("pdf", read(name))
    assert extract("pdf", read(name) + b"\r\n")


def chunk(kind, data=b""):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def picture(*before, width=3, height=2, colour=2, depth=8, interlace=0, rows=None, after=(), end=b""):
    rows = b"\0" * ((width * {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[colour] * depth + 7) // 8 * height + height) if rows is None else rows
    header = struct.pack(">IIBBBBB", width, height, depth, colour, 0, 0, interlace)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + b"".join(before) + chunk(b"IDAT", zlib.compress(rows) + end) + b"".join(after) + chunk(b"IEND")


@pytest.fixture
def engine(monkeypatch):
    """The image reader is not installed here. Only the check in front of it is under test."""
    calls = []

    def run(arguments, *, input, stdout, **_):
        calls.append(input)
        stdout.write(b"Synthetic words\n")
        return subprocess.CompletedProcess(arguments, 0)

    monkeypatch.setattr(document_worker.subprocess, "run", run)
    return calls


def test_an_ordinary_png_reaches_the_reader(engine):
    ordinary = (PNG_FILE, picture(), picture(chunk(b"gAMA", bytes(4)), chunk(b"sRGB", b"\0"), chunk(b"pHYs", bytes(9))),
                picture(chunk(b"PLTE", bytes(6)), chunk(b"tRNS", b"\0"), colour=3, depth=1), picture(colour=6, depth=16),
                picture(chunk(b"PLTE", bytes(6)), chunk(b"hIST", bytes(4)), colour=3, depth=1),
                picture(chunk(b"tRNS", bytes(2)), colour=0), picture(chunk(b"tRNS", bytes(6))),
                picture(colour=0, width=1, height=1, interlace=1, rows=b"\0\0"), picture(after=[chunk(b"tIME", bytes(7))]))
    for data in ordinary:
        assert extract("ocr-png", data) == b"Synthetic words\n"
    assert engine == list(ordinary)


ALTERED = {
    "after the end": PNG_FILE + HIDDEN, "line after the end": PNG_FILE + b"\n", "archive after the end": PNG_FILE + b"PK\x03\x04",
    "text": picture(chunk(b"tEXt", b"Comment\0" + HIDDEN)), "compressed text": picture(chunk(b"zTXt", b"Comment\0\0" + zlib.compress(HIDDEN))),
    "international text": picture(after=[chunk(b"iTXt", b"Comment\0\0\0\0\0" + HIDDEN)]), "camera data": picture(chunk(b"eXIf", HIDDEN)),
    "profile": picture(chunk(b"iCCP", b"Synthetic\0\0" + zlib.compress(HIDDEN))), "unknown chunk": picture(chunk(b"teSt", HIDDEN)),
    "animation": picture(chunk(b"acTL", bytes(8))), "long physical size": picture(chunk(b"pHYs", bytes(9) + HIDDEN)),
    "wrong checksum": picture()[:-14] + b"\0\0" + picture()[-12:], "after the pixels": picture(end=HIDDEN),
    "more rows than declared": picture(rows=b"\0" * 20 + HIDDEN), "fewer rows": picture(rows=b"\0" * 9), "no end": PNG_FILE[:-12],
    "end with content": picture()[:-12] + chunk(b"IEND", HIDDEN), "two headers": picture(chunk(b"IHDR", picture()[16:29])),
    "split pixels": picture(after=[chunk(b"sRGB", b"\0"), chunk(b"IDAT", b"")]), "wrong depth": picture(depth=4),
    "palette of a true colour picture": picture(chunk(b"PLTE", (HIDDEN * 99)[:768])), "histogram": picture(chunk(b"hIST", (HIDDEN * 99)[:512])),
    "palette after the pixels": picture(colour=3, after=[chunk(b"PLTE", bytes(6))]), "no palette": picture(colour=3),
    "palette of a wrong size": picture(chunk(b"PLTE", bytes(7)), colour=3), "palette beyond the depth": picture(chunk(b"PLTE", bytes(9)), colour=3, depth=1),
    "long transparency": picture(chunk(b"tRNS", (HIDDEN * 99)[:256])),
    "transparency beyond the palette": picture(chunk(b"PLTE", bytes(6)), chunk(b"tRNS", bytes(3)), colour=3, depth=1),
    "transparency with an alpha channel": picture(chunk(b"tRNS", bytes(2)), colour=6),
    "transparency before the palette": picture(chunk(b"tRNS", b"\0"), chunk(b"PLTE", bytes(6)), colour=3, depth=1),
    "histogram beyond the palette": picture(chunk(b"PLTE", bytes(6)), chunk(b"hIST", bytes(6)), colour=3, depth=1),
}


@pytest.mark.parametrize("name", ALTERED)
def test_a_png_that_carries_anything_but_pixels_is_held(engine, name):
    held("ocr-png", ALTERED[name])
    assert engine == []


def with_folder(content, method, *, name="word/", size=None):
    output = BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as target, zipfile.ZipFile(BytesIO(read("python-docx.docx"))) as source:
        for info in source.infolist():
            target.writestr(info.filename, source.read(info))
        folder = zipfile.ZipInfo(name)
        folder.compress_type = method
        target.writestr(folder, content)
    data = bytearray(output.getvalue())
    if size is not None:  # state another size in both headers, as a file that hides content would
        for magic, offset in ((b"PK\x03\x04", 22), (b"PK\x01\x02", 24)):
            start = data.rindex(magic)
            data[start + offset:start + offset + 4] = struct.pack("<I", size)
            data[start + offset - 8:start + offset - 4] = bytes(4)
    return bytes(data)


def test_data_in_a_directory_entry_of_a_word_file_is_held():
    assert extract("docx", with_folder(b"", zipfile.ZIP_STORED)) and extract("docx", with_folder(b"", zipfile.ZIP_DEFLATED))
    for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        held("docx", with_folder(HIDDEN, method))
        held("docx", with_folder(HIDDEN, method, size=0))
    assert "Synthetic_hidden_words" in extract("docx", with_folder(b"", zipfile.ZIP_STORED, name="Synthetic_hidden_words/")).decode()


RELS, TYPES, MAIN = "word/_rels/document.xml.rels", "[Content_Types].xml", "word/document.xml"
LINK = b'<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/%s" Target="%s"%s/></Relationships>'


def relation(identifier=b"rIdX", kind=b"styles", target=b"styles.xml", more=b""):
    return {RELS: lambda old: old.replace(b"</Relationships>", LINK % (identifier, kind, target, more))}


METADATA = {
    "relationship id": relation(identifier=HIDDEN),
    "relationship target": relation(target=HIDDEN),
    "relationship attribute": relation(more=b' note="' + HIDDEN + b'"'),
    "relationship text": {RELS: lambda old: old.replace(b"</Relationships>", HIDDEN + b"</Relationships>")},
    "relationship root": {RELS: lambda old: old.replace(b"<Relationships ", b'<Relationships note="' + HIDDEN + b'" ', 1)},
    "relationship type path": relation(kind=HIDDEN + b"/styles"),
    "package relationship": {"_rels/.rels": lambda old: old.replace(b"</Relationships>", LINK % (HIDDEN, b"theme", b"a", b""))},
    "content type text": {TYPES: lambda old: old.replace(b"</Types>", HIDDEN + b"</Types>")},
    "content type": {TYPES: lambda old: old.replace(b"</Types>", b'<Default Extension="x" ContentType="' + HIDDEN + b'"/></Types>')},
    "content type part": {TYPES: lambda old: old.replace(b"</Types>", b'<Override PartName="/' + HIDDEN + b'" ContentType="a"/></Types>')},
    "content type root": {TYPES: lambda old: old.replace(b"<Types ", b'<Types note="' + HIDDEN + b'" ', 1)},
    "document root": {MAIN: lambda old: old.replace(b"<w:document ", b'<w:document w:note="' + HIDDEN + b'" ', 1)},
    "document root name": {MAIN: lambda old: old.replace(b"<w:document ", b'<w:document Synthetic_hidden_words="1" ', 1)},
    "header root": {"word/header1.xml": lambda old: old.replace(b"<w:hdr ", b'<w:hdr w:note="' + HIDDEN + b'" ', 1)},
    "relationships of no part": {"word/_rels/Synthetichiddenwords.rels": b"<Relationships/>"},
}


@pytest.mark.parametrize("name", METADATA)
def test_text_in_the_parts_that_describe_a_word_file_is_reported(name):
    more = extract("docx", repack(METADATA[name])).decode().split("\0")[1]
    assert any(form in more for form in (SECRET, SECRET.replace(" ", "_"), SECRET.replace(" ", "")))
