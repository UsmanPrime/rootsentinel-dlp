import pytest

from app.document_worker import MAX_TEXT, extract
from app.errors import Indeterminate

from .test_enterprise_archives import zip_bytes


def docx(text):
    root = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    body = f'<w:document {root}><w:body>{text}</w:body></w:document>'.encode()
    return zip_bytes([("[Content_Types].xml", b"<Types/>"), ("word/document.xml", body)])


def test_worker_extracts_text_only_docx_and_preserves_paragraphs():
    data = docx("<w:p><w:r><w:t>Synthetic sample</w:t><w:tab/><w:t>Line</w:t></w:r></w:p>")
    assert extract("docx", data) == b"Synthetic sample\tLine\n"


@pytest.mark.parametrize("body", ["<!DOCTYPE test>", "<w:p><w:r><w:drawing/></w:r></w:p>",
                                  "<w:p>Unexpected direct text</w:p>"])
def test_worker_refuses_unsupported_or_unexamined_xml(body):
    with pytest.raises(Indeterminate, match="DOCUMENT_UNSUPPORTED"):
        extract("docx", docx(body))


def test_worker_checks_output_and_image_limits_before_ocr_execution():
    with pytest.raises(Indeterminate, match="DOCUMENT_EXHAUSTED"):
        extract("docx", docx("<w:p><w:r><w:t>" + "a" * MAX_TEXT + "</w:t></w:r></w:p>"))
    large_png_header = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"\x00\x00\xff\xff" * 2 + bytes(9)
    with pytest.raises(Indeterminate, match="DOCUMENT_EXHAUSTED"):
        extract("ocr-png", large_png_header)


def test_worker_extracts_a_text_pdf_in_the_optional_worker_environment():
    pytest.importorskip("pypdf", exc_type=ModuleNotFoundError)
    stream = b"BT /F1 12 Tf 72 720 Td (Synthetic readable PDF) Tj ET"
    objects = (
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream",
    )
    data = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, payload in enumerate(objects, 1):
        offsets.append(len(data))
        data.extend(f"{number} 0 obj\n".encode() + payload + b"\nendobj\n")
    xref = len(data)
    data.extend(b"xref\n0 6\n0000000000 65535 f \n")
    for offset in offsets:
        data.extend(f"{offset:010d} 00000 n \n".encode())
    data.extend(f"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode())
    assert extract("pdf", bytes(data)).strip() == b"Synthetic readable PDF"
