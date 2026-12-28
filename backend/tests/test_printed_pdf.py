"""Protected text that was printed to a PDF: the reader's spaces, wrapped lines, divided words, page breaks and empty pages."""
import textwrap
from time import perf_counter
import tracemalloc

import pytest

from app import enterprise_inspect, scans
from app.document_text import printed_forms
from app.document_worker import extract
from app.errors import Indeterminate

from .printed_note import LAST, NOTE
from .test_document_files import Direct, make_pdf, pdf, read, stream
from .test_enterprise_transforms import enterprise_client, policy  # noqa: F401
from .test_profiles import add
from .test_short_encodings import scan
from .test_tenant_pieces import registry  # noqa: F401

OTHER = "".join(f"Paragraph {n} of an unrelated synthetic catalogue describes article {n * 37} with {n % 7} colours and {n * 3} sizes. "
                f"It is delivered from shelf {n * 11 % 97} in the order of the list.\n" for n in range(1, 40))


def printed(text, width=78, end=""):
    """The lines of ``text`` on paper."""
    return [line + end for paragraph in text.splitlines() for line in textwrap.wrap(paragraph, width, break_long_words=False) or [""]]


def divided(lines):
    """Every third line gives the first letters of its last word to the line, as automatic hyphenation does."""
    out = list(lines)
    for number in range(0, len(out) - 1, 3):
        first, space, rest = out[number + 1].partition(" ")
        if len(first) > 6 and first.isalpha() and first.islower() and out[number][-1:].isalpha():
            out[number], out[number + 1] = f"{out[number]} {first[:3]}-", first[3:] + space + rest
    return out


def paper(pages):
    """A PDF with one text line for each line of each page. A page may also be given as its content."""
    def content(lines):
        if isinstance(lines, bytes):
            return lines
        shown = b"".join(b"(%s) Tj T*\n" % line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)").encode("latin-1") for line in lines)
        return b"BT /F1 9 Tf 11 TL 40 760 Td\n" + shown + b"ET"
    objects = [b"<< /Type /Catalog /Pages 2 0 R >>",
               b"<< /Type /Pages /Kids [%s] /Count %d >>" % (b" ".join(b"%d 0 R" % (4 + 2 * n) for n in range(len(pages))), len(pages)),
               b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"]
    for number, lines in enumerate(pages):
        objects += [b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents %d 0 R /Resources << /Font << /F1 3 0 R >> >> >>"
                    % (5 + 2 * number), stream(content(lines))]
    data, offsets = bytearray(b"%PDF-1.7\n"), []
    for number, payload in enumerate(objects, 1):
        offsets.append(len(data))
        data += b"%d 0 obj\n" % number + payload + b"\nendobj\n"
    start = len(data)
    data += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1) + b"".join(b"%010d 00000 n \n" % offset for offset in offsets)
    return bytes(data + b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start))


def pages(lines, size):
    return [lines[start:start + size] for start in range(0, len(lines), size)]


FILES = {
    "one page": lambda text: paper([printed(text, 110)]),
    "several pages": lambda text: paper(pages(printed(text), 20)),
    "spaces at line ends": lambda text: paper(pages(printed(text, end=" "), 30)),
    "hyphens at line ends": lambda text: paper(pages(divided(printed(text)), 30)),
    "no wrapped line": lambda text: paper([text.splitlines()]),
}


@pytest.fixture
def direct(monkeypatch):
    """The reader without its container."""
    evaluate = enterprise_inspect.evaluate
    monkeypatch.setattr(scans.enterprise_inspect, "evaluate", lambda *a, **k: evaluate(*a, **k | {"document_extractor": Direct()}))


@pdf
@pytest.mark.parametrize("name", [*FILES, "Microsoft Word"])
@pytest.mark.parametrize("rule_set", ["rs-policy-v7", "rs-policy-v8"])
def test_a_printed_protected_text_is_blocked(system, enterprise_client, direct, rule_set, name):  # noqa: F811
    add(system, "note", NOTE.encode())
    active = enterprise_client.get("/api/v1/policies/active").json()["id"]
    unindexed = {"confirm_unindexed_assets": 1} if rule_set == "rs-policy-v8" else {}
    assert enterprise_client.post("/api/v1/policies", json={"expected_version": active, "rule_set": rule_set, **unindexed}).status_code == 201
    data = read("word.pdf") if name == "Microsoft Word" else FILES[name](NOTE)
    assert scan(enterprise_client, data, "note.pdf")["outcome"] == "BLOCK"
    if name != "Microsoft Word":
        assert scan(enterprise_client, FILES[name](OTHER), "other.pdf")["outcome"] == "ALLOW"


@pdf
@pytest.mark.parametrize("name", [*FILES, "Microsoft Word"])
def test_a_printed_protected_text_is_blocked_by_structured_inspection(registry, name):  # noqa: F811
    asset = registry.protect(NOTE.encode(), "winnowing")

    def inspect(data):
        return registry(data, document_extractor=Direct(), format_hint="pdf")
    assert inspect(read("word.pdf") if name == "Microsoft Word" else FILES[name](NOTE)).matched_asset == asset
    if name != "Microsoft Word":
        assert inspect(FILES[name](OTHER)).decision == "ALLOW"


@pdf
def test_the_evidence_names_the_form_of_the_text(system, enterprise_client, direct):  # noqa: F811
    add(system, "note", NOTE[1:].replace("logistics counter", "front desk").encode())  # neither the blocks nor the chunks are the same
    assert policy(enterprise_client).status_code == 201
    response = enterprise_client.post("/api/v1/scans", params={"filename": "note.pdf"}, content=read("word.pdf"),
                                      headers={"Content-Type": "application/octet-stream"}).json()
    assert response["decision"]["reason"] == "INSPECTION_WINNOWING_THRESHOLD_MET"
    entry, = [entry for entry in response["detection"]["profiles"] if entry.get("view", {}).get("transform_id") == "rs-document-pdf-paragraphs-v1"]
    match, = entry["matches"]
    assert match["matched_bytes"] >= 2048 and match["distinct_fingerprints"] >= 4


@pytest.mark.parametrize("width", [24, 30, 41, 60])
@pytest.mark.parametrize("end", ["", " ", "\t \r"])
def test_wrapped_lines_are_joined(width, end):
    forms = dict(printed_forms("\n".join(printed(NOTE, width, end)).encode()))
    rebuilt = forms["paragraphs"].decode()
    assert " ".join(rebuilt.split()) == " ".join(NOTE.split())
    same = set(NOTE.splitlines()) & set(rebuilt.splitlines())
    assert len(same) >= 0.6 * len(NOTE.splitlines()), len(same)


def test_blanks_and_lost_blank_lines():
    text = b"First line  \nSecond line \n \n\x0c\nThird\tline\t\r\n"
    assert printed_forms(text)[0] == ("lines", b"First line\nSecond line\n\n\nThird\tline\n")
    long = b"A longer line that shows how much room there is on this page"
    forms = dict(printed_forms(b"A short line\nAnother one\n" + long + b"\n"))
    assert forms["lines-spaced"] == b"A short line\n\nAnother one\n\n" + long + b"\n"
    assert printed_forms(b"") == printed_forms(b" \n ") == [("lines", b"\n")]


@pytest.mark.parametrize("lines,expected", [
    (["The transport of the inter-", "ferometer is planned."], "The transport of the interferometer is planned."),
    (["The measurement of the long-", "term series is long-term work."], "The measurement of the long-term series is long-term work."),
    (["A visit by the board of Baden-", "Baden is planned."], "A visit by the board of Baden-Baden is planned."),
    (["The numbers from 1990-", "1995 are missing today."], "The numbers from 1990-1995 are missing today."),
])
def test_a_hyphen_at_the_end_of_a_line(lines, expected):
    assert dict(printed_forms("\n".join(lines).encode()))["paragraphs"].decode() == expected + "\n"


EMPTY = {
    "no operators": b"", "graphics state": b"q 0 g 1 0 0 1 0 0 cm Q", "clip only": b"q 0 0 612 792 re W* n Q",
    "one blank": b"BT /F1 12 Tf 72 720 Td ( ) Tj ET", "several blanks": b"BT /F1 12 Tf 72 720 Td [(  ) -20 ( )] TJ T* ( ) Tj ET",
}
NOT_EMPTY = {
    "filled shape": b"0 0 9 9 re f", "line": b"0 0 m 9 9 l S", "curve": b"0 0 m 1 2 3 4 5 6 c b*", "shading": b"/Sh1 sh",
}


def with_page(content):
    """A PDF whose first page has the given content and whose second page has words."""
    return paper([content, ["Synthetic words"]])


@pdf
@pytest.mark.parametrize("name", EMPTY)
def test_an_empty_page_in_a_readable_pdf_is_allowed(name):
    data = with_page(EMPTY[name])
    assert extract("pdf", data).split(b"\0")[0].split() == [b"Synthetic", b"words"]
    with pytest.raises(Indeterminate, match="DOCUMENT_INCOMPLETE"):
        extract("pdf", make_pdf(content=EMPTY[name]))  # nothing in the whole file can be read


@pdf
@pytest.mark.parametrize("name", NOT_EMPTY)
def test_a_page_that_shows_something_else_than_text_is_held(name):
    with pytest.raises(Indeterminate, match="DOCUMENT_"):
        extract("pdf", with_page(NOT_EMPTY[name]))


@pdf
def test_the_empty_page_of_a_word_file_is_allowed():
    text = extract("pdf", read("word.pdf")).split(b"\0")[0].decode()
    assert text.rstrip().endswith(LAST) and "\n \n" in text


@pytest.mark.parametrize("name,text", {
    "one long line": b"a" * 131_071, "one long line of words": b"ab " * 43_690, "blanks": b" " * 131_071, "blanks and a letter": b" " * 131_070 + b"a",
    "lines of blanks": (b" " * 200 + b"\n") * 652, "tabs before letters": b"\t a" * 43_690, "empty lines": b"\n" * 131_071,
    "one letter lines": b"a\n" * 65_535, "hyphens": b"ab-\n" * 32_767, "only hyphens": b"-" * 131_071, "hyphen lines": b"-\n" * 65_535,
    "long word with a hyphen": b"a" * 65_000 + b"-\n" + b"a" * 65_000, "hyphens in a word": b"a-" * 65_535, "wide letters": "\u0416".encode() * 65_535,
}.items(), ids=lambda value: value if isinstance(value, str) else "")
def test_the_largest_texts_stay_inside_the_limits(name, text):
    started = perf_counter()
    printed_forms(text)
    assert perf_counter() - started < 1.0, name
    tracemalloc.start()
    printed_forms(text)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert peak < 32 * 1024 * 1024, (name, peak)
