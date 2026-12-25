"""Whole-file hex and Base32 as ordinary tools write it, and ordinary text that only resembles it."""
from base64 import b32encode
from hashlib import md5, sha1, sha256
from io import BytesIO
from zipfile import ZipFile

import pytest

from app.canaries import SYNTHETIC_TOKEN
from app.errors import Indeterminate

from .rescan_support import add_canary
from .test_enterprise_transforms import SOURCE, enterprise_client, inspect_views, policy  # noqa: F401
from .test_gateway import release, submit
from .test_profiles import add

HEX, BASE32 = SOURCE.hex().encode(), b32encode(SOURCE)
AMBIGUOUS = b"234567ABCDEF2345" * 4


def archived(data):
    output = BytesIO()
    with ZipFile(output, "w") as target:
        target.writestr("note.txt", data)
    return output.getvalue()


def lines(data, width, newline=b"\n", end=None):
    return newline.join(data[index:index + width] for index in range(0, len(data), width)) + (newline if end is None else end)


@pytest.mark.parametrize("end", [b"", b"\n", b"\r\n", b"\n\n"], ids=["none", "lf", "crlf", "blank"])
@pytest.mark.parametrize("encoded", [HEX, HEX.upper(), BASE32], ids=["hex", "upper-hex", "base32"])
def test_one_line_is_decoded_with_any_line_ending(encoded, end):
    assert inspect_views(encoded + end)[1].data == SOURCE


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("width", [1, 2, 8, 14, 15, 16, 60, 76, 256, 257, 300])
@pytest.mark.parametrize("encoded", [HEX, BASE32], ids=["hex", "base32"])
def test_any_consistent_line_length_is_decoded(encoded, width, newline):
    for end in (b"", newline, newline * 2):
        assert inspect_views(lines(encoded, width, newline, end))[1].data == SOURCE


BOM = b"\xef\xbb\xbf"
BLANKS = {
    "space": lambda data: data + b" ", "space-lf": lambda data: data + b" \n", "tab-lf": lambda data: data + b"\t\n",
    "blank-line-before": lambda data: b"\n" + data, "space-before": lambda data: b" " + data, "bom-crlf": lambda data: BOM + data + b"\r\n",
    "bom": lambda data: BOM + data, "space-in-each-line": lambda data: lines(data, 64, b" \n"), "tab-crlf-lines": lambda data: lines(data, 76, b"\t\r\n"),
    "indented-lines": lambda data: b"  " + lines(data, 60, b"\n  ", b"\n"), "bom-lines": lambda data: BOM + lines(data, 64, b"\r\n"),
}


@pytest.mark.parametrize("form", BLANKS.values(), ids=list(BLANKS))
@pytest.mark.parametrize("encoded", [HEX, BASE32, BASE32.lower()], ids=["hex", "base32", "lower-base32"])
def test_blanks_and_a_byte_order_mark_do_not_hide_an_encoding(encoded, form):
    assert inspect_views(form(encoded))[1].data == SOURCE


@pytest.mark.parametrize("newline", [b"\n", b"\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("width", [14, 16, 60, 76, 257])
def test_lower_case_base32_is_decoded_in_lines(width, newline):
    assert inspect_views(lines(BASE32.lower(), width, newline))[1].data == SOURCE


@pytest.mark.parametrize("data", [lines(HEX, 40) + lines(HEX, 64), HEX[:40] + b"\n" + lines(HEX[40:], 64)], ids=["twice", "short-first"])
def test_hex_in_usual_lines_of_different_lengths_is_decoded(data):
    assert SOURCE in inspect_views(data)[1].data


def test_many_blanks_take_one_pass():
    for data in (b" " * 400_000, b"a" + b" " * 400_000 + b"b", b"ab \n" * 100_000, (b"a" + b"\t" * 1000) * 400):
        try:
            inspect_views(data)
        except Indeterminate:
            pass


def test_base32_without_a_digit_in_its_first_line_is_decoded():
    data = b"\x00" * 40 + SOURCE
    assert inspect_views(lines(b32encode(data), 20))[1].data == data


@pytest.mark.parametrize("data,reason", [
    (AMBIGUOUS, "INCOMPLETE"), (AMBIGUOUS + b"\n", "INCOMPLETE"), (lines(AMBIGUOUS, 8), "INCOMPLETE"), (lines(AMBIGUOUS, 16), "INCOMPLETE"),
    (HEX[:-1], "MALFORMED"), (HEX[:-1] + b"\n", "MALFORMED"), (HEX[:50].upper() + HEX[50:] + b"\n", "MALFORMED"),
    (BASE32[:-1] + b"\n", "MALFORMED"), (BASE32.rstrip(b"=")[:-1], "MALFORMED"),
    (lines(HEX, 64, b"\r"), "MALFORMED"), (lines(BASE32, 76, b"\r"), "MALFORMED"), (lines(HEX, 64, b"\r", b""), "MALFORMED"),
    (HEX[:150] + b"\nnote\n" + HEX[150:], "MALFORMED"), (HEX[:200] + b"\n" + HEX[200:260] + b"-" + HEX[260:], "MALFORMED"),
    (BASE32[:120] + b"\nnote\n" + BASE32[120:], "MALFORMED"), (lines(HEX[:-1], 300), "MALFORMED"), (lines(HEX, 300) + HEX, "MALFORMED"), (lines(BASE32[:-1], 260), "MALFORMED"),
])
def test_ambiguous_or_malformed_encoded_content_is_held(data, reason):
    with pytest.raises(Indeterminate, match=f"INSPECTION_{reason}"):
        inspect_views(data)


@pytest.mark.parametrize("text", [
    "".join(f"{n}\n" for n in range(1, 400)), "".join(f"{n}\n" for n in range(1000, 1301)), "3\n5\n4\n2\n" * 16, "1\n0\n1\n" * 33,
    "A\nB\nC\nD\nF\n" * 13, "LHR\nJFK\nISB\nKHI\n" * 12, "A2\nB3\nC4\n" * 21, "ADD\nBAD\nCAFE\nFACE\nBEEF\n" * 12,
    "".join(sha1(str(n).encode()).hexdigest()[:7] + "\n" for n in range(35)), "3.14159\n", "3" * 1001 + "\n", "1415926535" * 100,
    "".join(sha256(str(n).encode()).hexdigest() + "\n" for n in range(41)), sha256(b"x").hexdigest() + "\n",
    md5(b"x").hexdigest() + "\n", sha256(b"x").hexdigest() + "  file.bin\n", "ABCDEFGHIJKLMNOPQRSTUVWXYZ" * 3 + "\n", "=" * 60 + "\n",
    "TITLE" + "=" * 60 + "\n", "\n\n\n", "word\n" * 40,
    # The first line is a hash or a long number, and the rest is ordinary text.
    sha1(b"x").hexdigest() + "\n\nRelease notes\n- one change\n- another change\n", md5(b"x").hexdigest() + "\n# comment\n",
    sha256(b"x").hexdigest() + "\n# comment\n",
    "20261224101112123\nname,amount\nfirst,1\nsecond,2\n", "4000123412341234\nA\n",
    "".join(kind(str(n).encode()).hexdigest() + "\n" for n in range(20) for kind in (sha1, sha256)),
    "requirements2installfirst\nThen read the rest.\n", "\ufeffword\r\n" * 3,
])
def test_ordinary_text_that_resembles_an_encoding_is_not_held(text):
    assert inspect_views(text.encode())[0].data == text.encode()


@pytest.mark.parametrize("encoded", [HEX + b"\n", HEX + b"\r\n", BASE32 + b"\n", lines(HEX, 300), lines(BASE32, 12), HEX + b" ",
                                     BOM + HEX + b"\r\n", BASE32.lower() + b"\n", archived(HEX + b" ")],
                         ids=["hex-lf", "hex-crlf", "base32-lf", "hex-300", "base32-12", "hex-space", "hex-bom", "lower-base32", "zip-hex-space"])
def test_the_gateway_blocks_encoded_protected_content(system, enterprise_client, encoded):
    add(system, "Protected calibration", SOURCE)
    assert policy(enterprise_client).status_code == 201
    result = submit(enterprise_client, encoded).json()
    assert (result["state"], result["reason"]) == ("BLOCKED", "INSPECTION_EXACT_PROTECTED_FILE")
    assert release(enterprise_client, result["id"]).status_code == 409


def test_the_gateway_blocks_a_canary_in_one_line_of_hex(system, enterprise_client):
    add_canary(system, SYNTHETIC_TOKEN, synthetic=False)
    assert policy(enterprise_client).status_code == 201
    result = submit(enterprise_client, SYNTHETIC_TOKEN.encode().hex().encode() + b"\n").json()
    assert (result["state"], result["reason"]) == ("BLOCKED", "CANARY_TOKEN_MATCHED")
