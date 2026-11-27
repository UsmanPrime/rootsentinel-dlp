"""The base64 decoder of rule set rs-policy-v4: runs, alphabets, wrapping, alignment, depth and bounds. Pure code."""
import base64
from hashlib import sha256
import logging
import os

import pytest

from app import rescan
from app.rescan import MAX_DEPTH, MIN_RUN, RescanLimitExceeded, Run, decode_layers, find_runs, variants

RAW = bytes(range(33, 126)) * 4            # 372 printable bytes
STANDARD = base64.b64encode(RAW)


def payloads(data, **kwargs):
    return [s.data for s in decode_layers(data, **kwargs)]


def finds(data, raw=RAW, depth=1, **kwargs):
    return [s for s in decode_layers(data, **kwargs) if s.depth == depth and raw in s.data]


# ------------------------------------------------------------------------------------------------ alphabets, spans
def test_a_plain_run_decodes_to_the_original_bytes_with_its_span():
    (segment,) = finds(b"prefix " + STANDARD + b" suffix")
    assert segment.span == (7, 7 + len(STANDARD)) and segment.run == segment.span
    assert (segment.variant, segment.shift, segment.depth, segment.parent) == ("standard", 0, 1, None)
    assert segment.data == RAW and segment.encoded_length == len(STANDARD)


def test_the_url_safe_alphabet_is_found_and_labelled():
    raw = RAW + bytes([0xFB, 0xFF, 0xBF])
    text = base64.urlsafe_b64encode(raw)
    assert b"-" in text and b"_" in text
    (segment,) = finds(text, raw)
    assert segment.variant == "url-safe" and segment.data == raw


def test_a_standard_run_with_plus_and_slash_is_found():
    raw = RAW + bytes([0xFB, 0xFF, 0xBF])
    text = base64.b64encode(raw)
    assert b"+" in text and b"/" in text
    assert finds(text, raw)[0].variant == "standard"


def test_the_two_alphabets_are_never_mixed_in_one_run():
    standard = base64.b64encode(bytes([0xFB, 0xFF, 0xBF]) * 12)
    url = base64.urlsafe_b64encode(bytes([0xFB, 0xFF, 0xBF]) * 12)
    assert b"+" in standard and b"-" in url
    runs = find_runs(standard + url)
    assert [r.variant for r in runs] == ["standard", "url-safe"]
    assert all(not ({b"+", b"/"} & set(bytes([c]) for c in r.text) and {b"-", b"_"} & set(bytes([c]) for c in r.text)) for r in runs)


def test_a_run_ends_at_any_other_byte_so_quotes_tags_and_uris_delimit_it():
    for wrapper in (b'{"k": "%s"}', b"<data>%s</data>", b"data:text/plain;base64,%s", b"[%s,%s]", b"key=%s;", b"(%s)"):
        text = wrapper % ((STANDARD,) * wrapper.count(b"%s"))
        found = [s for s in decode_layers(text) if s.shift == 0 and s.depth == 1]
        assert len(found) == wrapper.count(b"%s") and all(s.data == RAW for s in found), wrapper


def test_runs_shorter_than_the_minimum_are_not_decoded():
    assert MIN_RUN == 32
    short = base64.b64encode(b"x" * 21)               # 28 characters
    assert len(short) < MIN_RUN and decode_layers(short) == []
    edge = base64.b64encode(b"x" * 24)                # exactly 32 characters
    assert len(edge) == MIN_RUN and decode_layers(edge)[0].data == b"x" * 24     # unpadded: the other alignments follow
    assert decode_layers(b"a" * 31) == [] and decode_layers(b"") == []


def test_the_minimum_counts_characters_after_the_line_breaks_are_removed():
    raw = b"y" * 30                                   # 40 characters, wrapped into two lines of 20
    text = base64.b64encode(raw)
    wrapped = text[:20] + b"\n" + text[20:]
    assert [s.data for s in decode_layers(wrapped)][0] == raw
    assert decode_layers(text[:20] + b"\n" + text[20:24]) == []   # 24 characters joined: below the minimum


def test_a_base64_encoded_canary_is_long_enough():
    from app.canaries import SYNTHETIC_TOKEN
    text = base64.b64encode(SYNTHETIC_TOKEN.encode())
    assert len(text) == 44 and finds(text, SYNTHETIC_TOKEN.encode())


# ------------------------------------------------------------------------------------------------ wrapping
@pytest.mark.parametrize("newline", [b"\n", b"\r\n"])
def test_mime_and_pem_wrapped_lines_form_one_run(newline):
    for width in (76, 64):
        lines = [STANDARD[i:i + width] for i in range(0, len(STANDARD), width)]
        text = b"-----BEGIN DATA-----" + newline + newline.join(lines) + newline + b"-----END DATA-----" + newline
        (segment,) = finds(text)
        assert segment.data == RAW
        assert text[segment.span[0]:segment.span[1]].replace(b"\r", b"").replace(b"\n", b"") == STANDARD


def test_a_padded_line_ends_the_block_so_padding_in_the_middle_makes_separate_runs():
    one, two = base64.b64encode(b"a" * 29), base64.b64encode(b"b" * 29)   # both end with padding
    assert one.endswith(b"=") and two.endswith(b"=")
    found = [s.data for s in decode_layers(one + b"\n" + two + b"\n") if s.shift == 0 and s.depth == 1]
    assert found == [b"a" * 29, b"b" * 29]
    assert [s.data for s in decode_layers(one + two) if s.shift == 0 and s.depth == 1] == [b"a" * 29, b"b" * 29]


def test_unequal_lines_are_separate_runs():
    one, two = base64.b64encode(b"a" * 60), base64.b64encode(b"b" * 90)
    found = [s.data for s in decode_layers(one + b"\n" + two + b"\n") if s.shift == 0 and s.depth == 1]
    assert found == [b"a" * 60, b"b" * 90]


# ------------------------------------------------------------------------------------------------ alignment
@pytest.mark.parametrize("glue", [1, 2, 3, 4, 5])
def test_a_run_glued_to_leading_alphanumerics_is_decoded_at_the_right_alignment(glue):
    segments = finds(b"x" * glue + STANDARD)
    assert segments, glue
    if glue % 4:
        assert {s.shift for s in segments} == {glue % 4} and all(s.span == (0, glue + len(STANDARD)) for s in segments)
    else:
        assert segments[0].shift == 0     # four glued characters are one decoded quantum; the rest stays aligned


def test_every_variant_that_decodes_is_kept_and_wrong_alignments_are_only_extra_segments():
    shifts = sorted(s.shift for s in decode_layers(b"xy" + STANDARD))
    assert shifts == [0, 1, 2, 3]


def test_strict_decoding_gives_a_single_variant_for_a_padded_run_only():
    assert [shift for shift, _ in variants(Run(0, len(STANDARD), STANDARD, "standard"))] == [0, 1, 2, 3]   # unpadded: all four
    padded = base64.b64encode(b"z" * 29)
    assert padded.endswith(b"=") and [shift for shift, _ in variants(Run(0, len(padded), padded, "standard"))] == [0]


def test_an_unpadded_partial_trailing_quantum_is_completed():
    text = base64.b64encode(b"q" * 31).rstrip(b"=")
    assert len(text) % 4 and decode_layers(text)[0].data == b"q" * 31
    dropped = decode_layers(base64.b64encode(b"q" * 30) + b"A")        # one stray character: dropped
    assert dropped[0].data == b"q" * 30


def test_a_truncated_run_still_decodes_its_prefix():
    cut = STANDARD[:-6]
    assert any(s.data == RAW[:len(s.data)] and len(s.data) > 250 for s in decode_layers(cut))


# ------------------------------------------------------------------------------------------------ bad input
def test_malformed_input_is_ignored_and_never_crashes(caplog):
    caplog.set_level(logging.DEBUG)
    samples = [os.urandom(4096), b"=" * 100, b"A" * 31 + b"=", b"=" + STANDARD, STANDARD[:40] + b"=" + STANDARD[40:],
               STANDARD[:50] + b"==" + STANDARD[50:], b"+" * 64, b"-" * 64, b"/" * 40 + b"_" * 40,
               STANDARD.replace(b"A", b"!", 3), b"\x00" * 100 + STANDARD, b"====" * 20, b"A=A=A=A=" * 10]
    for data in samples:
        decode_layers(data)
    assert caplog.records == []


def test_mixed_alphabet_input_does_not_crash_and_still_yields_both_halves():
    both = base64.b64encode(RAW)[:80] + b"-_" + base64.urlsafe_b64encode(RAW)[:80]
    assert decode_layers(both)


def test_padding_in_the_middle_does_not_crash():
    text = STANDARD[:100] + b"==" + STANDARD[100:]
    assert decode_layers(text) is not None


def test_decoding_does_not_log_or_print_content(caplog, capsys):
    caplog.set_level(logging.DEBUG)
    decode_layers(STANDARD)
    out = capsys.readouterr()
    assert out.out == "" and out.err == "" and caplog.records == []


# ------------------------------------------------------------------------------------------------ depth and bounds
def test_double_encoded_content_is_decoded_at_depth_two():
    segments = decode_layers(base64.b64encode(STANDARD))
    depth_two = [s for s in segments if s.depth == 2 and s.data == RAW]
    assert len(depth_two) == 1
    outer = segments[depth_two[0].parent]
    assert outer.depth == 1 and outer.data == STANDARD and depth_two[0].span == outer.span


def test_depth_three_is_not_decoded():
    """A documented limitation: content three layers deep is not searched."""
    assert MAX_DEPTH == 2
    triple = base64.b64encode(base64.b64encode(STANDARD))
    segments = decode_layers(triple)
    assert max(s.depth for s in segments) == 2
    assert not any(RAW in s.data for s in segments)
    assert any(s.data == STANDARD for s in segments)       # the third layer itself is visible as bytes, undecoded


def test_decoded_bytes_are_within_the_budget_and_exceeding_it_raises():
    data = STANDARD * 3
    assert sum(len(s.data) for s in decode_layers(data)) <= rescan.budget_for(len(data))
    with pytest.raises(RescanLimitExceeded):
        decode_layers(STANDARD, budget=100)
    assert rescan.budget_for(0) == 1 << 20 and rescan.budget_for(1000) == 6000 + (1 << 20)


def test_the_budget_is_never_reached_by_honest_content_of_any_shape():
    for text in (b"xy" + STANDARD * 50, base64.b64encode(STANDARD * 50), base64.b64encode(b"xy" + STANDARD * 50)):
        assert sum(len(s.data) for s in decode_layers(text)) <= rescan.budget_for(len(text))


def test_output_is_deterministic():
    data = b"ab" + STANDARD + b"\n" + base64.b64encode(STANDARD)
    first = [(s.index, s.parent, s.run, s.span, s.variant, s.shift, s.depth, sha256(s.data).hexdigest()) for s in decode_layers(data)]
    assert first == [(s.index, s.parent, s.run, s.span, s.variant, s.shift, s.depth, sha256(s.data).hexdigest()) for s in decode_layers(data)]


def test_compact_regex_preserves_legacy_decoder_results(monkeypatch):
    from random import Random
    import re

    from app import rescan

    rng = Random(1462)
    pieces = (b"A", b"z", b"-", b"+", b"\\/", b"\\u002F", b"\\u002b", b"=", b"\\u003D",
              b" ", b"\\n", b"\\r\\n", b"\r\n", b"\n", b"(", b"\\u002a", b'"')
    inputs = [b"A" * 65536 + b"="]
    inputs.extend(b"".join(rng.choices(pieces, weights=(30, 30, 3, 3, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1),
                                       k=rng.randrange(30, 650))) for _ in range(150))
    new = [rescan.decode_layers(data) for data in inputs]
    # The previous parser expressed even a plain ASCII stretch as per-character alternatives.
    token = re.compile(rb"(?!(?<=\\)[nr])(?:%s){%d,}%s{0,2}" % (rescan._CHAR, rescan.MIN_LINE, rescan._PAD))
    line = re.compile(rb"(?:%s)+%s{0,2}" % (rescan._CHAR, rescan._PAD))
    monkeypatch.setattr(rescan, "_TOKEN", token)
    monkeypatch.setattr(rescan, "_LINE", line)
    assert [rescan.decode_layers(data) for data in inputs] == new
