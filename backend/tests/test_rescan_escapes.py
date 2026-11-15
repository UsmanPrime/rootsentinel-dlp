"""Decoder coverage fixes inside rs-policy-v4 (chunk T3.1): escaped base64, literal line breaks, the shift rule for
unpadded runs, the decode budget and the purity of the decoder. Pure code, no database."""
import ast
import base64
from hashlib import sha256
import logging
import os
from pathlib import Path
import random

import pytest

from app import rescan
from app.rescan import MIN_RUN, RescanLimitExceeded, Run, decode_layers, find_runs, variants

RAW = bytes(range(33, 126)) * 4                          # 372 printable bytes
TRAILER = bytes([0xFB, 0xFF, 0xBF]) * 2                  # "+/+/+/" in the standard alphabet
ESCAPED_RAW = RAW + TRAILER
ESCAPED_TEXT = base64.b64encode(ESCAPED_RAW)
assert b"+" in ESCAPED_TEXT and b"/" in ESCAPED_TEXT

DOTNET_UPPER = {b"+": b"\\u002B", b"/": b"\\u002F", b"=": b"\\u003D"}
DOTNET_LOWER = {b"+": b"\\u002b", b"/": b"\\u002f", b"=": b"\\u003d"}


def php(text):
    """PHP json_encode default: only the slash is escaped."""
    return text.replace(b"/", b"\\/")


def dotnet(text, table=DOTNET_UPPER):
    """System.Text.Json: plus, slash and equals sign are escaped as \\uXXXX."""
    return b"".join(table.get(text[i:i + 1], text[i:i + 1]) for i in range(len(text)))


def finds(data, raw=RAW, depth=1):
    return [s for s in decode_layers(data) if s.depth == depth and raw in s.data]


def pem_lines(text, width=64):
    return [text[i:i + width] for i in range(0, len(text), width)]


def unpadded_glued(raw, glue, filler=b"Q"):
    """Glue characters in front of unpadded base64 and filler after it, so the whole length is a multiple of four
    and strict decoding succeeds at the wrong alignment."""
    text = base64.b64encode(raw).rstrip(b"=")
    return b"xyz"[:glue] + text + filler * ((-(glue + len(text))) % 4)


# ------------------------------------------------------------------------------------------------ escapes
@pytest.mark.parametrize("encode", [php, dotnet, lambda t: dotnet(t, DOTNET_LOWER)], ids=["php", "dotnet", "dotnet_lower"])
def test_escaped_base64_decodes_and_the_span_covers_the_escaped_text_in_original_offsets(encode):
    escaped = encode(ESCAPED_TEXT)
    assert b"\\" in escaped and escaped != ESCAPED_TEXT
    data = b'{"name":"export.bin","content":"' + escaped + b'"}'
    (segment,) = finds(data, ESCAPED_RAW)
    assert segment.data == ESCAPED_RAW and segment.shift == 0
    assert data[segment.span[0]:segment.span[1]] == escaped            # original bytes, backslashes included
    assert segment.run == segment.span and segment.encoded_length == len(ESCAPED_TEXT)


def test_escaped_padding_is_recognised_and_ends_the_run():
    raw = RAW + b"\xfb"                                    # 373 bytes: padded text
    text = base64.b64encode(raw)
    assert text.endswith(b"=")
    escaped = dotnet(text)
    assert escaped.endswith(b"\\u003D")
    data = b'"' + escaped + b'",' + b"A" * 40
    (segment,) = finds(data, raw)
    assert data[segment.span[0]:segment.span[1]] == escaped and segment.shift == 0     # strict decoding of a padded run


def test_escapes_apply_anywhere_and_not_only_inside_json():
    for wrapper in (b"%s", b"x = '%s';", b"<a href=%s>", b"// %s\n"):
        assert finds(wrapper % php(ESCAPED_TEXT), ESCAPED_RAW), wrapper


def test_other_backslash_sequences_are_not_base64_and_end_the_run():
    left, right = ESCAPED_TEXT[:40], ESCAPED_TEXT[40:]
    for other in (b"\\u0041", b"\\\\", b"\\t", b'\\"', b"\\u002G"):
        assert not finds(left + other + right, ESCAPED_RAW), other
        assert not any(r.text == ESCAPED_TEXT for r in find_runs(left + other + right)), other
    assert [r.text for r in find_runs(b"\\\\" + left + b"\\\\")] == [left]


def test_an_escaped_slash_inside_a_url_safe_neighbour_splits_where_the_second_alphabet_starts():
    standard = base64.b64encode(bytes([0xFB, 0xFF, 0xBF]) * 12)
    url = base64.urlsafe_b64encode(bytes([0xFB, 0xFF, 0xBF]) * 12)
    data = php(standard) + url
    runs = find_runs(data)
    assert [r.variant for r in runs] == ["standard", "url-safe"]
    assert data[runs[0].start:runs[0].end] == php(standard) and data[runs[1].start:runs[1].end] == url


def test_spans_stay_in_original_offsets_when_many_escapes_come_first():
    first = php(ESCAPED_TEXT)
    second = dotnet(ESCAPED_TEXT)
    data = b"[" + first + b"," + first + b"," + second + b"]"
    assert [data[s.span[0]:s.span[1]] for s in finds(data, ESCAPED_RAW)] == [first, first, second]


def test_the_normalised_text_is_never_logged_or_printed(caplog, capsys):
    with caplog.at_level(logging.DEBUG):
        decode_layers(php(ESCAPED_TEXT) + b"\n" + dotnet(ESCAPED_TEXT))
    assert not caplog.records and capsys.readouterr() == ("", "")


# ------------------------------------------------------------------------------------------------ literal line breaks
@pytest.mark.parametrize("separator", [b"\\n", b"\\r\\n", b"\\r"])
def test_literal_line_breaks_join_wrapped_lines_inside_a_json_string(separator):
    text = base64.b64encode(RAW)
    body = separator.join(pem_lines(text))
    data = b'{"pem":"-----BEGIN CERTIFICATE-----' + separator + body + separator + b'-----END CERTIFICATE-----"}'
    (segment,) = finds(data)
    assert segment.data == RAW and segment.shift == 0
    assert data[segment.span[0]:segment.span[1]] == body                # first line to last line, breaks included
    assert segment.encoded_length == len(text)


def test_a_literal_break_does_not_glue_its_letter_onto_the_next_line():
    text = base64.b64encode(RAW)
    data = b"x\\n" + b"\\n".join(pem_lines(text)) + b"\\n"
    assert [s.shift for s in finds(data)] == [0]                         # "\nMIIC" is not the token "nMIIC"
    assert all(not run.text.startswith(b"n") for run in find_runs(data))


def test_the_n_or_r_rule_applies_directly_after_a_backslash_and_only_to_those_letters():
    text = base64.b64encode(RAW)
    assert [r.text for r in find_runs(b"n" + text)] == [b"n" + text]
    assert [r.text for r in find_runs(b"\\n" + text)] == [text]
    assert [r.text for r in find_runs(b"\\r" + text)] == [text]
    assert [r.text for r in find_runs(b"\\t" + text)] == [b"t" + text]


def test_a_quote_bounds_a_block_of_literal_breaks_but_not_a_block_of_real_ones():
    text = base64.b64encode(RAW)
    lines = pem_lines(text, 76)
    for quote in (b'"', b"'"):
        literal = quote + b"\\n".join(lines) + quote
        assert [r.text for r in find_runs(literal)] == [text]
    for separator in (b"\n", b"\r\n"):
        runs = find_runs(b'"' + separator.join(lines) + b'"')
        assert text not in [r.text for r in runs]                        # the stricter rule of real breaks is unchanged
        assert runs[0].text == lines[0]                                  # the quoted first line is a run of its own


def test_a_quote_is_a_boundary_only_directly_before_the_first_line():
    text = base64.b64encode(RAW)
    lines = pem_lines(text, 76)
    assert [r.text for r in find_runs(b"key=" + b'"' + b"\\n".join(lines) + b'"')] == [text]
    runs = find_runs(b"; abc" + b"\\n".join(lines) + b'"')               # glue in front of the first line: not a line start
    assert text not in [r.text for r in runs] and runs[0].text == b"abc" + lines[0]


# ------------------------------------------------------------------------------------------------ the shift rule
@pytest.mark.parametrize("glue", [1, 2, 3])
@pytest.mark.parametrize("size", [370, 371, 372])
def test_an_unpadded_run_glued_to_a_multiple_of_four_is_decoded_at_the_right_alignment(glue, size):
    raw = RAW[:size]
    data = unpadded_glued(raw, glue)
    assert len(data) % 4 == 0 and not data.endswith(b"=")
    (run,) = find_runs(data)
    decoded = dict(variants(run))
    assert decoded[glue].startswith(raw) and len(decoded[glue]) - len(raw) in range(0, 3)
    assert 0 in decoded and not decoded[0].startswith(raw)               # strict decoding alone succeeds, misaligned


def test_a_padded_run_keeps_strict_first_and_tries_shifts_only_when_it_fails():
    padded = base64.b64encode(b"z" * 29)
    assert padded.endswith(b"=") and len(padded) % 4 == 0
    assert [s for s, _ in variants(Run(0, len(padded), padded, "standard"))] == [0]
    glued = b"x" + padded
    assert dict(variants(Run(0, len(glued), glued, "standard")))[1] == b"z" * 29


def test_identical_results_of_two_shifts_are_kept_once():
    run = Run(0, 41, b"A" * 41, "standard")                              # shifts 0 and 1 both decode to 30 zero bytes
    assert [s for s, _ in variants(run)] == [0, 2, 3]


def test_a_glue_prefix_of_four_on_a_padded_run_leaves_garbage_in_front_the_documented_gap():
    raw = RAW[:371]
    padded = base64.b64encode(raw)
    assert padded.endswith(b"=")
    (segment,) = decode_layers(b"wxyz" + padded)
    assert segment.shift == 0 and segment.data == base64.b64decode(b"wxyz") + raw     # content intact, garbage before it
    assert segment.data != raw                                          # so an exact match fails


# ------------------------------------------------------------------------------------------------ purity
def test_the_decoder_imports_and_calls_nothing_that_could_read_state():
    tree = ast.parse(Path(rescan.__file__).read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module and node.level == 0}
    assert imported == {"base64", "bisect", "binascii", "dataclasses", "re"}      # no sqlalchemy, no app module, no os, no logging
    assert not any(isinstance(node, ast.ImportFrom) and node.level for node in ast.walk(tree))
    called = {node.func.id for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not called & {"open", "print", "input", "exec", "eval", "getattr", "setattr", "__import__"}
    assert not any(isinstance(node, (ast.Global, ast.Nonlocal)) and getattr(node, "names", None) != ["total"] for node in ast.walk(tree))
    state = [name for name, value in vars(rescan).items() if isinstance(value, (list, dict, set)) and not name.startswith("__")]
    assert state == ["_UNESCAPED"]                                       # one constant table that nothing writes


# ------------------------------------------------------------------------------------------------ the budget
def test_one_mebibyte_of_unpadded_benign_base64_stays_within_the_budget():
    data = base64.b64encode(os.urandom(786432))                          # 1 MiB of text without padding
    assert len(data) == 1048576 and not data.endswith(b"=")
    segments = decode_layers(data)                                       # must not raise
    assert {s.shift for s in segments if s.depth == 1} == {0, 1, 2, 3}
    assert sum(len(s.data) for s in segments) <= rescan.budget_for(len(data))


def test_a_benign_double_encoded_file_of_one_mebibyte_stays_within_the_budget():
    inner = base64.b64encode(os.urandom(589824))                         # 786,432 characters without padding
    data = base64.b64encode(inner)
    assert len(data) == 1048576 and not data.endswith(b"=") and not inner.endswith(b"=")
    segments = decode_layers(data)                                       # must not raise
    assert any(s.depth == 2 for s in segments) and any(s.data == inner for s in segments)
    total = sum(len(s.data) for s in segments)
    assert total <= rescan.budget_for(len(data)) and total > 4 * len(data) + rescan.BUDGET_FLOOR   # the old factor would have refused it


def test_a_genuinely_oversized_nested_input_exceeds_the_real_budget():
    assert set(base64.b64decode(b"VVVV")) == {ord("U")}                  # "V" decodes to "U" under every alignment; "U" is base64 again
    with pytest.raises(RescanLimitExceeded):
        decode_layers(b"V" * 524288)
    small = b"V" * 65536
    assert sum(len(s.data) for s in decode_layers(small)) <= rescan.budget_for(len(small))


# ------------------------------------------------------------------------------------------------ randomized
def test_randomized_escapes_breaks_glue_and_padding_recover_the_content():
    rng = random.Random(20261115)
    styles = {"plain": 0, "php": 0, "dotnet": 0, "wrap_real": 0, "wrap_literal": 0, "unpadded_glue": 0}
    for case in range(180):
        raw = bytes(rng.getrandbits(8) for _ in range(rng.randint(30, 400)))
        text = base64.b64encode(raw)
        style = rng.choice(sorted(styles))
        styles[style] += 1
        if style == "php":
            data = b'{"a":"' + php(text) + b'"}'
        elif style == "dotnet":
            data = b'{"a":"' + dotnet(text, rng.choice([DOTNET_UPPER, DOTNET_LOWER])) + b'"}'
        elif style == "wrap_real":
            data = rng.choice([b"\n", b"\r\n"]).join(pem_lines(text, 64)) + b"\n"
        elif style == "wrap_literal":
            data = b'"' + rng.choice([b"\\n", b"\\r\\n"]).join(pem_lines(text, 64)) + b'"'
        elif style == "unpadded_glue":
            data = unpadded_glued(raw, rng.randint(1, 3))
        else:
            data = text
        segments = [s for s in decode_layers(data) if s.depth == 1]
        assert any(s.data[:len(raw)] == raw for s in segments), (case, style)
        for segment in segments:
            assert 0 <= segment.span[0] < segment.span[1] <= len(data)
    assert all(count > 10 for count in styles.values())
