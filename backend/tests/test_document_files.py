"""Ordinary Word and PDF files from nine independent libraries, and altered copies that could hide text."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
from uuid import uuid4
import zipfile

import pytest

from app import enterprise_inspect
from app.content_views import Inspection
from app.document_worker import SEPARATOR, extract
from app.enterprise_jobs import Organization, TenantAsset
from app.errors import Indeterminate
from app.tenant_inspection import LIMITS, inspect_tenant

FILES = Path(__file__).parent / "documents"
TITLE, PROPERTY = "Synthetic quarterly report", "Synthetic title property"
LINK = "https://example.test/synthetic-link"
EXPECTED = {
    "python-docx.docx": (["Body with bold and coloured text.", "Synthetic cell", "Second page"],
                         ["Synthetic header text", "Synthetic footer text", "Synthetic comment text", "Synthetic author", PROPERTY]),
    "docx-js.docx": (["Body with bold", "Synthetic cell"],
                     ["Synthetic header text", "Synthetic footnote text", "Synthetic comment text", "Synthetic author", PROPERTY, LINK]),
    "pandoc.docx": (["Body with bold, italic and a link.", "First item", "Synthetic quote"], ["Synthetic footnote text", LINK]),
    "reportlab.pdf": (["Synthetic cell 42", "Second page"], [LINK, PROPERTY, "Synthetic author"]),
    "fpdf2.pdf": (["Embedded font text \u00e9\u0416"], [LINK, "Synthetic note text", "Synthetic outline", PROPERTY]),
    "pymupdf.pdf": (["Body text to highlight"], [LINK, "Synthetic highlight note", "Synthetic note text", "Synthetic outline", PROPERTY]),
    "pdfkit.pdf": (["Second page"], [LINK, "Synthetic note text", "Synthetic outline", PROPERTY]),
    "pdf-lib.pdf": ([], [PROPERTY]),
    "edge.pdf": (["Body with bold and a link.", "Synthetic cell 42"], [LINK, PROPERTY]),
}
W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
pdf = pytest.mark.skipif(not __import__("importlib.util").util.find_spec("pypdf"), reason="pypdf belongs to the parser image")


def read(name):
    """A sample. Word files are kept as their parts, which can be reviewed, and are packed here."""
    if not name.endswith(".docx"):
        return (FILES / name).read_bytes()
    folder, output = FILES / name.removesuffix(".docx"), BytesIO()
    parts = sorted((path for path in folder.rglob("*") if path.is_file()), key=lambda path: (path.name != "[Content_Types].xml", str(path)))
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as target:
        for path in parts:
            target.writestr(zipfile.ZipInfo(path.relative_to(folder).as_posix()), path.read_bytes(), zipfile.ZIP_DEFLATED)
    return output.getvalue()


@pytest.mark.parametrize("name", [pytest.param(name, marks=pdf if name.endswith("pdf") else ()) for name in EXPECTED])
def test_every_visible_and_hidden_text_of_an_ordinary_file_is_read(name):
    body, more = extract(name.rpartition(".")[2], read(name)).decode().split("\0")
    assert TITLE in body and all(text in body for text in EXPECTED[name][0])
    assert all(text in more for text in EXPECTED[name][1])
    assert not any(text in body for text in EXPECTED[name][1])  # the main text stays comparable with a protected text


def repack(changes, *, name="python-docx.docx", rename=()):
    source, output = zipfile.ZipFile(BytesIO(read(name))), BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as target:
        parts = {info.filename: source.read(info) for info in source.infolist()}
        for part, change in changes.items():
            parts[part] = change(parts.get(part)) if callable(change) else change
        for part, content in parts.items():
            target.writestr(dict(rename).get(part, part), content)
    return output.getvalue()


def body(xml):
    return lambda old: old.replace(b"<w:body>", b"<w:body>" + xml.encode(), 1)


PICTURE = b"\x89PNG\r\n\x1a\nSynthetic"
RELS = "word/_rels/document.xml.rels"


def linked(kind, target, mode="External"):
    link = (f'<Relationship Id="rIdX" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{kind}" '
            f'Target="{target}" TargetMode="{mode}"/></Relationships>').encode()
    return {RELS: lambda old: old.replace(b"</Relationships>", link)}


HOLDS = {
    "picture part": {"word/media/image1.png": PICTURE},
    "other preview": {"docProps/thumbnail.jpeg": PICTURE},
    "macro part": {"word/vbaProject.bin": b"x"},
    "macro type": {"[Content_Types].xml": lambda old: old.replace(b"wordprocessingml.document.main+xml", b"macroEnabled.main+xml")},
    "template type": {"[Content_Types].xml": lambda old: old.replace(b"document.main+xml", b"template.main+xml")},
    "embedded object": {"word/embeddings/oleObject1.bin": b"x"},
    "printer settings": {"word/printerSettings1.bin": b"x"},
    "glossary": {"word/glossary/document.xml": b"<x/>"},
    "imported part": {"word/afchunk1.html": b"text"},
    "remote template": linked("attachedTemplate", "https://example.test/a.dotm"),
    "remote picture": linked("image", "https://example.test/a.png"),
    "remote header": linked("header", "https://example.test/a.xml"),
    "embedded package": linked("package", "embeddings/a.xlsx", "Internal"),
    "drawing": {"word/document.xml": body("<w:p><w:r><w:drawing/></w:r></w:p>")},
    "old picture": {"word/document.xml": body("<w:p><w:r><w:pict/></w:r></w:p>")},
    "imported chunk": {"word/document.xml": body("<w:altChunk/>")},
    "object in a property": {"word/document.xml": body("<w:p><w:pPr><w:object/></w:pPr></w:p>")},
    "text outside a run": {"word/document.xml": body("<w:p>Synthetic</w:p>")},
    "text in a property": {"word/document.xml": body("<w:p><w:pPr>Synthetic</w:pPr></w:p>")},
    "unknown element": {"word/document.xml": body("<w:synthetic/>")},
    "foreign element": {"word/document.xml": body('<x:p xmlns:x="urn:x"/>')},
    "comment": {"word/styles.xml": lambda old: old.replace(b"</w:styles>", b"<!-- Synthetic --></w:styles>")},
    "instruction": {"word/styles.xml": lambda old: old.replace(b"</w:styles>", b"<?synthetic text?></w:styles>")},
    "document type": {"word/settings.xml": b"<!DOCTYPE x><x/>"},
    "field with other content": {"word/document.xml": body(
        '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r><w:r><w:instrText> INCLU</w:instrText></w:r>'
        '<w:r><w:instrText>DETEXT "a.docx"</w:instrText></w:r></w:p>')},
    "simple field with other content": {"word/document.xml": body('<w:p><w:fldSimple w:instr=" DDEAUTO x"/></w:p>')},
    "deep nesting": {"word/document.xml": body("<w:sdt><w:sdtContent>" * 40 + "</w:sdtContent></w:sdt>" * 40)},
    "too many parts": {f"customXml/item{n}.xml": b"<x/>" for n in range(2, 60)},
    "too large": {"word/styles.xml": b"<x>" + b"a" * (1024 * 1024) + b"</x>"},
}


@pytest.mark.parametrize("name", HOLDS)
def test_a_word_file_that_could_hide_something_is_held(name):
    with pytest.raises(Indeterminate, match="DOCUMENT_(UNSUPPORTED|EXHAUSTED|MALFORMED)"):
        extract("docx", repack(HOLDS[name]))


SECRET = "Synthetic hidden words"
SHOWN = {
    "hidden run": {"word/document.xml": body(f"<w:p><w:r><w:rPr><w:vanish/></w:rPr><w:t>{SECRET}</w:t></w:r></w:p>")},
    "deleted run": {"word/document.xml": body(f"<w:p><w:del><w:r><w:delText>{SECRET}</w:delText></w:r></w:del></w:p>")},
    "split runs": {"word/document.xml": body("<w:p><w:r><w:t>Synthetic hid</w:t></w:r><w:r><w:t>den words</w:t></w:r></w:p>")},
    "control": {"word/document.xml": body(f"<w:sdt><w:sdtContent><w:p><w:r><w:t>{SECRET}</w:t></w:r></w:p></w:sdtContent></w:sdt>")},
    "bookmark": {"word/document.xml": body(f'<w:bookmarkStart w:id="1" w:name="{SECRET}"/>')},
    "field": {"word/document.xml": body(f'<w:p><w:fldSimple w:instr="QUOTE {SECRET}"/></w:p>')},
    "style": {"word/styles.xml": lambda old: old.replace(b"</w:styles>", f'<w:style w:styleId="{SECRET}"/></w:styles>'.encode())},
    "variable": {"word/settings.xml": f'<w:settings {W}><w:docVars><w:docVar w:name="x" w:val="{SECRET}"/></w:docVars></w:settings>'.encode()},
    "revision id": {"word/settings.xml": f'<w:settings {W} w:rsidR="{SECRET}"/>'.encode()},
    "custom data": {"customXml/item1.xml": f"<x>{SECRET}</x>".encode()},
    "custom data name": {"customXml/item1.xml": SECRET.replace(" ", "_").join(("<", "/>")).encode()},
    "element name": {"word/fontTable.xml": f"<x><{SECRET.replace(' ', '_')}/></x>".encode()},
    "prefix": {"word/fontTable.xml": f"<{SECRET.replace(' ', '_')}:x xmlns:{SECRET.replace(' ', '_')}='http://schemas.x'/>".encode()},
    "known namespace": {"word/fontTable.xml": f"<x xmlns='http://schemas.x/{SECRET}'/>".encode()},
    "namespace": {"word/settings.xml": f'<w:settings {W} xmlns:x="{SECRET}"/>'.encode()},
    "property": {"docProps/app.xml": f"<Properties><Company>{SECRET}</Company></Properties>".encode()},
    "footnote": {"word/footnotes.xml": f"<w:footnotes {W}><w:footnote><w:p><w:r><w:t>{SECRET}</w:t></w:r></w:p></w:footnote></w:footnotes>".encode()},
    "link": linked("hyperlink", "https://example.test/" + SECRET),
}


@pytest.mark.parametrize("name", SHOWN)
def test_text_in_an_unusual_place_is_read(name):
    text = extract("docx", repack(SHOWN[name])).decode()
    assert SECRET in text.replace("_", " ")


def test_the_word_container_has_no_unexplained_bytes():
    data = read("docx-js.docx")
    directory = data.index(b"PK\x01\x02")
    assert extract("docx", data)
    for altered in (data + b"x", b"x" + data, data[:directory] + b"Synthetic" + data[directory:], data[:-2] + b"\x01\x00x",
                    data[:-30], data[:directory + 8] + b"\x01" + data[directory + 9:]):
        with pytest.raises(Indeterminate, match="DOCUMENT_"):
            extract("docx", altered)


def test_packages_written_to_a_stream_and_padded_by_word_are_read():
    class Pipe(BytesIO):
        def seekable(self):
            return False

        def tell(self):
            raise OSError

    source, output = zipfile.ZipFile(BytesIO(read("pandoc.docx"))), Pipe()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as target:
        for info in source.infolist():
            target.writestr(info.filename, source.read(info))
    assert output.getvalue()[6] & 8  # sizes follow the content
    assert extract("docx", output.getvalue()) == extract("docx", read("pandoc.docx"))
    for padding, accepted in ((b"\x28\xa0\x00\x00" + bytes(20), True), (b"\x28\xa0\x00\x00" + b"Synthetic".ljust(20, b"\0"), False)):
        output = BytesIO()
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as target:
            for info in source.infolist():
                copy = zipfile.ZipInfo(info.filename)
                copy.compress_type = zipfile.ZIP_DEFLATED
                if info.filename == "[Content_Types].xml":
                    copy.extra = b"\x20\xa2" + len(padding).to_bytes(2, "little") + padding
                target.writestr(copy, source.read(info))
        if accepted:
            assert extract("docx", output.getvalue())
        else:
            with pytest.raises(Indeterminate, match="DOCUMENT_UNSUPPORTED"):
                extract("docx", output.getvalue())


def make_pdf(extra=(), *, page=b"", catalog=b"", content=b"BT /F1 12 Tf 72 720 Td (Synthetic page) Tj ET", font=None, resources=b"", tail=b""):
    """A plain one page file. ``extra`` objects start at number 6."""
    objects = [b"<< /Type /Catalog /Pages 2 0 R " + catalog + b" >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
               b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 5 0 R /Resources << /Font << /F1 4 0 R >> "
               + resources + b" >> " + page + b" >>",
               font or b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>", stream(content), *extra]
    data, offsets = bytearray(b"%PDF-1.7\n"), []
    for number, payload in enumerate(objects, 1):
        offsets.append(len(data))
        data += b"%d 0 obj\n" % number + payload + b"\nendobj\n"
    data += tail
    start = len(data)
    data += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1) + b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    return bytes(data + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start))


def stream(content, entries=b""):
    return b"<< " + entries + b" /Length %d >>\nstream\n" % len(content) + content + b"\nendstream"


FORM = b"/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /Font << /F1 4 0 R >> >>"
SHOW = b"BT /F1 12 Tf 10 10 Td (Synthetic form words) Tj ET"
IMAGE = stream(b"\0", b"/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8 /ColorSpace /DeviceGray")
ANNOTATION = b"<< /Type /Annot /Rect [0 0 9 9] /Subtype %s >>"
PDF_HOLDS = {
    "picture": dict(extra=[IMAGE], resources=b"/XObject << /I 6 0 R >>"),
    "unused picture": dict(extra=[IMAGE]),
    "inline picture": dict(content=b"BT /F1 12 Tf (Synthetic) Tj ET BI /W 1 /H 1 /BPC 8 /CS /G ID \x00 EI"),
    "unknown stream": dict(extra=[stream(b"Synthetic")]),
    "attachment": dict(extra=[stream(b"Synthetic", b"/Type /EmbeddedFile")]),
    "attachment list": dict(catalog=b"/Names << /EmbeddedFiles << /Names [] >> >>"),
    "script": dict(catalog=b"/OpenAction << /S /JavaScript /JS (app.alert\\(1\\)) >>"),
    "launch": dict(page=b"/Annots [6 0 R]", extra=[ANNOTATION % b"/Link /A << /S /Launch >>"]),
    "other file": dict(page=b"/Annots [6 0 R]", extra=[ANNOTATION % b"/Link /A << /S /GoToR /F (a.pdf) >>"]),
    "page action": dict(page=b"/AA << >>"),
    "form fields": dict(catalog=b"/AcroForm << /Fields [] >>"),
    "field annotation": dict(page=b"/Annots [6 0 R]", extra=[ANNOTATION % b"/Widget"]),
    "media annotation": dict(page=b"/Annots [6 0 R]", extra=[ANNOTATION % b"/RichMedia"]),
    "text in an appearance": dict(page=b"/Annots [6 0 R]", extra=[ANNOTATION % b"/FreeText /AP << /N 7 0 R >>", stream(SHOW, FORM)]),
    "text in a pattern": dict(extra=[stream(SHOW, b"/PatternType 1 /PaintType 1 /TilingType 1 /BBox [0 0 9 9] /XStep 9 /YStep 9")]),
    "drawn font": dict(font=b"<< /Type /Font /Subtype /Type3 /CharProcs << >> /Encoding << >> >>"),
    "unmapped font": dict(font=b"<< /Type /Font /Subtype /Type0 /BaseFont /X /Encoding /Identity-H /DescendantFonts [] >>"),
    "unnamed letters": dict(font=b"<< /Type /Font /Subtype /Type1 /BaseFont /X /Encoding << /Differences [65 /g17] >> >>"),
    "embedded font without map": dict(font=b"<< /Type /Font /Subtype /TrueType /BaseFont /X /FontDescriptor << >> >>"),
    "endless form": dict(extra=[stream(SHOW + b" /X Do", FORM.replace(b"/Font <<", b"/XObject << /X 6 0 R >> /Font <<", 1))],
                         resources=b"/XObject << /X 6 0 R >>", content=b"/X Do"),
    "false font": dict(extra=[stream(b"Synthetic")], catalog=b"/Extra << /FontFile2 6 0 R >>"),
    "false profile": dict(extra=[stream(b"Synthetic")], catalog=b"/Extra [/ICCBased 6 0 R]"),
    "false character map": dict(extra=[stream(b"Synthetic")], catalog=b"/Extra << /ToUnicode 6 0 R >>"),
    "text between packed objects": dict(extra=[stream(b"7 0 8 14 (one) Synthetic(two)", b"/Type /ObjStm /N 2 /First 9")]),
    "earlier version": dict(tail=b"5 0 obj\n" + stream(SHOW) + b"\nendobj\n"),
    "no text": dict(content=b"0 0 9 9 re f"),
}


@pdf
@pytest.mark.parametrize("name", PDF_HOLDS)
def test_a_pdf_that_could_hide_something_is_held(name):
    assert extract("pdf", make_pdf()).split(b"\0")[0] == b"Synthetic page\n"
    with pytest.raises(Indeterminate, match="DOCUMENT_"):
        extract("pdf", make_pdf(**PDF_HOLDS[name]))


@pdf
def test_text_in_a_form_a_note_and_the_metadata_is_read():
    data = make_pdf(extra=[stream(SHOW, FORM), ANNOTATION % b"/Text /Contents (Synthetic note words)",
                           stream(b"<x:xmpmeta xmlns:x='a'>Synthetic metadata words</x:xmpmeta>", b"/Type /Metadata /Subtype /XML"),
                           b"<< /Type /StructElem /S /Span /ActualText (Synthetic replacement words) >>"],
                    resources=b"/XObject << /X 6 0 R >>", page=b"/Annots [7 0 R]", catalog=b"/Metadata 8 0 R",
                    content=b"BT /F1 12 Tf 72 720 Td (Synthetic page) Tj ET /X Do")
    text, more = extract("pdf", data).decode().split("\0")
    assert "Synthetic page" in text and "Synthetic form words" in text
    for words in ("Synthetic note words", "Synthetic metadata words", "Synthetic replacement words"):
        assert words in more


PAGE = b"BT /F1 12 Tf 72 720 Td (Synthetic page) Tj ET "
SILENT = {
    "marked content": dict(content=b"/Span << /ActualText (Synthetic hidden words) >> BDC " + PAGE + b"EMC"),
    "comment": dict(content=PAGE + b"(a \\) % (b) c) pop % Synthetic hidden words\n"),
    "unused operand": dict(content=PAGE + b"(Synthetic hidden words) pop"),
    "name": dict(catalog=b"/Extra /Synthetic#20hidden#20words"),
    "key": dict(catalog=b"/Synthetic#20hidden#20words 1"),
    "font program": dict(extra=[stream(b"\x00\x01\x00\x00\x01Synthetic hidden words\x01")], catalog=b"/Extra << /FontFile2 6 0 R >>"),
    "wide font program": dict(extra=[stream(b"\x00\x01\x00\x00\x01" + "Synthetic hidden words".encode("utf-16-be"))],
                              catalog=b"/Extra << /FontFile2 6 0 R >>"),
    "function": dict(extra=[stream(b"{ Synthetic hidden words }", b"/FunctionType 4")]),
    "drawing without text": dict(extra=[stream(b"1 0 0 rg % Synthetic hidden words", FORM)]),
}


@pdf
@pytest.mark.parametrize("name", SILENT)
def test_text_that_a_pdf_carries_without_showing_is_read(name):
    assert "Synthetic hidden words" in extract("pdf", make_pdf(**SILENT[name])).decode().split("\0")[1]


@pdf
def test_a_damaged_pdf_is_held():
    data = read("reportlab.pdf")
    for altered in (data[:-200], data[:900] + b"\0" * 50 + data[950:], data.replace(b"startxref", b"startxxxx"), re.sub(rb"/Kids \[.*?\]", b"/Kids [1 0 R]", data)):
        with pytest.raises(Indeterminate, match="DOCUMENT_"):
            extract("pdf", altered)


def test_the_two_texts_become_separate_views_and_the_first_one_matches_exactly():
    class Extractor:
        def extract(self, _kind, data):
            return extract("docx", data)

    inspection = Inspection(read("python-docx.docx"), LIMITS)
    enterprise_inspect._extract(inspection, lambda: None, "synthetic.docx", Extractor())
    views = {view.provenance.transform_id: view.data for view in inspection.views}
    whole = extract("docx", read("python-docx.docx"))
    assert (views["rs-document-docx-v1"], views["rs-document-docx-parts-v1"]) == tuple(whole.split(SEPARATOR))


class Direct:
    """The worker without its container."""

    def extract(self, kind, data):
        return extract(kind, data)


@pytest.mark.parametrize("name", [pytest.param(name, marks=pdf if name.endswith("pdf") else ()) for name in EXPECTED])
def test_an_ordinary_file_is_allowed_and_a_protected_text_in_any_part_is_blocked(system, name):
    db, tenant = system[1], str(uuid4())
    kind = name.rpartition(".")[2]
    whole = extract(kind, read(name)).split(SEPARATOR)

    def verdict(*protected):
        with db.transaction() as s:
            for raw in protected:
                s.add(TenantAsset(tenant_id=tenant, id=str(uuid4()), label="Synthetic", size=len(raw), sha256=sha256(raw).hexdigest(),
                                  merkle_root="0" * 64))
        with db.transaction() as s:
            return inspect_tenant(s, tenant, read(name), document_extractor=Direct(), format_hint=kind).decision

    with db.transaction() as s:
        s.add(Organization(id=tenant, name="Synthetic"))
    assert verdict(b"Unrelated protected synthetic content") == "ALLOW"
    for text in whole:  # the page text, then the headers, notes and properties
        with db.transaction() as s:
            s.query(TenantAsset).filter_by(tenant_id=tenant).delete()
        assert verdict(text) == "BLOCK"
