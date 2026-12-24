"""Whole-file hex and Base32 as ordinary tools write it, and ordinary text that only resembles it."""
from base64 import b32encode
from hashlib import md5, sha1, sha256

import pytest

from app.canaries import SYNTHETIC_TOKEN
from app.errors import Indeterminate

from .rescan_support import add_canary
from .test_enterprise_transforms import SOURCE, enterprise_client, inspect_views, policy  # noqa: F401
from .test_gateway import release, submit
from .test_profiles import add

HEX, BASE32 = SOURCE.hex().encode(), b32encode(SOURCE)
AMBIGUOUS = b"234567ABCDEF2345" * 4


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


def test_base32_without_a_digit_in_its_first_line_is_decoded():
    data = b"\x00" * 40 + SOURCE
    assert inspect_views(lines(b32encode(data), 20))[1].data == data


@pytest.mark.parametrize("data,reason", [
    (AMBIGUOUS, "INCOMPLETE"), (AMBIGUOUS + b"\n", "INCOMPLETE"), (lines(AMBIGUOUS, 8), "INCOMPLETE"), (lines(AMBIGUOUS, 16), "INCOMPLETE"),
    (HEX[:-1], "MALFORMED"), (HEX[:-1] + b"\n", "MALFORMED"), (HEX[:50].upper() + HEX[50:] + b"\n", "MALFORMED"),
    (BASE32[:-1] + b"\n", "MALFORMED"), (BASE32.rstrip(b"=")[:-1], "MALFORMED"),
    (lines(HEX[:-1], 300), "MALFORMED"), (lines(HEX, 300) + HEX, "MALFORMED"), (lines(BASE32[:-1], 260), "MALFORMED"),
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
])
def test_ordinary_text_that_resembles_an_encoding_is_not_held(text):
    assert inspect_views(text.encode())[0].data == text.encode()


@pytest.mark.parametrize("encoded", [HEX + b"\n", HEX + b"\r\n", BASE32 + b"\n", lines(HEX, 300), lines(BASE32, 12)],
                         ids=["hex-lf", "hex-crlf", "base32-lf", "hex-300", "base32-12"])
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
