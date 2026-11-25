"""Independent selector oracle and bounded coverage tests."""
from hashlib import sha256
from random import Random

import pytest

from app import winnowing as win, winnowing_eval as layers, winnowing_match as matching
from app.errors import Indeterminate


def oracle(values, width):
    windows = (range(start, start + width) for start in range(len(values) - width + 1))
    selected = [min(window, key=lambda index: (values[index], -index)) for window in windows]
    return list(dict.fromkeys(selected))


def gram_rank(gram):
    return sum((byte + 1) * 257 ** power for power, byte in enumerate(reversed(gram))) % 2**64


def test_rightmost_ties_and_complete_window_boundaries():
    assert list(win.select_positions([8, 2, 2, 2, 9, 1], 3)) == [2, 3, 5]
    assert list(win.select_positions([1] * 7, 4)) == [3, 4, 5, 6]
    assert list(win.select_positions([1] * 3, 4)) == []
    assert list(win.select_positions([1] * 4, 4)) == [3]


@pytest.mark.parametrize("size,count", [(0, 0), (127, 0), (128, 1), (382, 1), (383, 1), (384, 2)])
def test_short_and_full_window_vectors(size, count):
    data = b"A" * size
    fp = win.fingerprint(data)
    assert fp.count == count
    if count:
        first = min(255, size - 128)
        assert fp.spans == {sha256(b"A" * 128).hexdigest(): [(first, size)]}
    else:
        assert not fp.spans


def test_selector_and_rolling_rank_match_independent_oracle():
    rng = Random(842103)
    for _ in range(100):
        values = [rng.randrange(8) for _ in range(rng.randrange(1, 380))]
        width = rng.randint(1, len(values))
        assert list(win.select_positions(iter(values), width)) == oracle(values, width)
    for size in (128, 129, 382, 383, 384, 690, 1024):
        data = rng.randbytes(size)
        ranks = [gram_rank(data[i:i + 128]) for i in range(size - 127)]
        assert list(win.ranks(data)) == ranks
        chosen = oracle(ranks, min(len(ranks), 256))
        assert set(win.fingerprint(data).spans) == {sha256(data[i:i + 128]).hexdigest() for i in chosen}


def test_shifted_region_at_guarantee_boundary():
    rng = Random(39)
    for _ in range(24):
        region = rng.randbytes(383)
        left = win.fingerprint(rng.randbytes(30) + region + rng.randbytes(90))
        right = win.fingerprint(rng.randbytes(191) + region + rng.randbytes(110))
        assert any((start + 161, end + 161) in right.spans.get(key, [])
                   for key, spans in left.spans.items() for start, end in spans if start >= 30 and end <= 413)


def test_rank_collision_never_makes_distinct_bytes_equal(monkeypatch):
    def collision(data):
        return iter([0] * (len(data) - 127))
    monkeypatch.setattr(win, "ranks", collision)
    left = win.fingerprint(bytes(range(256)) * 2)
    right = win.fingerprint(b"Z" * 512)
    assert left.count == right.count and len(left.spans) > 1
    assert not (left.spans.keys() & right.spans.keys())


def test_coverage_unions_overlaps_preserves_gaps_and_counts_distinct_digests():
    fp = win.Fingerprints(600, 6, {"one": [(12, 150), (350, 478)], "two": [(40, 168)]})
    rows = {"one": [("v", "a")], "two": [("v", "a"), ("v2", "a2")]}
    report, _ = matching.evidence(fp, rows, matching.Expansion(5))
    assert [(m.version_id, m.matched_bytes, m.distinct_fingerprints, m.intervals) for m in report.matches] == [
        ("v", 284, 2, [(12, 168), (350, 478)]), ("v2", 128, 1, [(40, 168)])]
    with pytest.raises(Indeterminate, match="WINNOWING_LIMIT"):
        matching.evidence(fp, rows, matching.Expansion(3))


def test_input_key_and_span_limits_are_independent(monkeypatch):
    data = Random(99).randbytes(4096)
    for constant, cap in (("MAX_BYTES", 4095), ("MAX_KEYS", 1), ("MAX_SPANS", 1)):
        with monkeypatch.context() as limits:
            limits.setattr(win, constant, cap)
            with pytest.raises(Indeterminate, match="WINNOWING_LIMIT"):
                win.fingerprint(data)


def test_depth_aggregation_chooses_one_coherent_parent_and_run_interpretation():
    def occurrence(index, parent, run, depth, content):
        return layers.Occurrence(index, parent, run, run, "standard", 0, depth, 1500, content)

    items = [
        occurrence(0, None, (0, 3000), 1, 0),
        occurrence(1, 0, (0, 1500), 2, 1),
        occurrence(2, None, (0, 3000), 1, 2),
        occurrence(3, 2, (5, 1505), 2, 3),
        occurrence(4, None, (3010, 6000), 1, 4),
        occurrence(5, 4, (0, 1500), 2, 5),
    ]
    counts = {i: {"v": layers.Contribution("a", covered, 1500, set(digests))}
              for i, covered, digests in ((0, 1400, "ab"), (2, 1300, "cde"), (1, 1200, "ab"),
                                           (3, 1100, "cd"), (5, 800, "ae"))}
    depth1 = layers._combine(items, counts, 1, matching.Expansion(100))["v"]
    depth2 = layers._combine(items, counts, 2, matching.Expansion(100))["v"]
    assert (depth1.covered, depth1.digests, depth1.runs) == (1400, set("ab"), 1)
    assert (depth2.covered, depth2.digests, depth2.runs, depth2.size) == (2000, set("abe"), 2, 3000)


def test_decoded_presentation_keeps_canary_and_counts_truncated_entries_once(monkeypatch):
    from app import scans
    from app.canaries import CANARY_ID
    from app.schemas import EncodingInfo, ProfileEvidence

    def entry(profile, omitted=0):
        return ProfileEvidence(profile_id=profile, chunk_count=0, matches=[],
                               encoding=EncodingInfo(depth=1, omitted_after=omitted))

    monkeypatch.setattr(scans, "MAX_DECODED_ENTRIES", 2)
    shown = scans._shown_decoded([entry("legacy"), entry(CANARY_ID, 5)], [entry(win.PROFILE_ID)] * 2, 5)
    assert [(one.profile_id, one.encoding.omitted_after) for one in shown] == [(CANARY_ID, 0), (win.PROFILE_ID, 7)]
