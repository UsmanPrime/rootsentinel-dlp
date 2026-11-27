"""Rule set rs-policy-v4: the base64 decode and rescan layer, judged end to end.

Every encoded variant is ALLOW under rs-policy-v3 (the gap this closes) and BLOCK under rs-policy-v4. The split
attack (a protected file cut into pieces that are each below a threshold and each encoded) is closed by the
per-depth aggregate. Thresholds are never summed between the upload and a decoded layer, or between depths.
"""
import base64
import json
import logging
import os
from pathlib import Path

import pytest
from sqlalchemy import select

from app import rescan, rescan_eval
from app.crypto.cdc import cdc_chunks
from app.models import Asset
from app.policy import RULE_SET_V3, RULE_SET_V4, evaluate, policy_view
from app.synthetic import protected_sample, source_sample

from .rescan_support import (FIXTURES, PLAIN, PROTECTED, add, add_canary, aggregate_entries, base64_fixtures, decoded,
                             register_protected, scan, segment_entries, use_rule_set, use_v3, use_v4)
from .test_canaries import api_scan, events, table_dump
from .test_gateway import release, submit
from .test_profiles import FIXED, CDC
from .test_visitor import start  # noqa: F401  (a fixture)

CANARY = "rs-canary-v1"
BLOCKS = [PLAIN["protected"][i * 1024:(i + 1) * 1024] for i in range(8)]     # eight distinct fixed chunks


def b64(data):
    return base64.b64encode(data)


def outcome(result):
    return result.decision.outcome, result.decision.reason


# ---------------------------------------------------------------------------------------------- the gap and its closure
def source_bytes(source):
    return PLAIN[source] if source in PLAIN else (base64_fixtures.synthetic_decoy() if source == "canary_decoy"
                                                  else base64_fixtures.SYNTHETIC_TOKEN.encode())


def expected_text(name):
    """The bytes of the upload that the first decoded entry's encoded_span must cover (escapes and literal breaks included)."""
    source, variant = name.split(".")
    raw = source_bytes(source)
    standard = b64(raw)
    trailer = b64(raw + base64_fixtures.URL_TRAILER * 2)
    text = standard
    pem_lines = [text[i:i + (64 if len(text) > 200 else 20)] for i in range(0, len(text), 64 if len(text) > 200 else 20)]
    return {"standard": standard, "urlsafe": base64.urlsafe_b64encode(raw + base64_fixtures.URL_TRAILER),
            "mime76_crlf": standard, "mime76_lf": standard, "data_uri": standard, "json_string": standard,
            "double": b64(standard), "glued1": b"x" + standard, "glued2": b"xy" + standard, "glued3": b"xyz" + standard,
            "php": base64_fixtures.php_style(trailer), "dotnet": base64_fixtures.dotnet_style(trailer),
            "pem_json": b"\\n".join(pem_lines),
            "uglued1": base64_fixtures.glued_unpadded(raw, 1), "uglued2": base64_fixtures.glued_unpadded(raw, 2),
            "uglued3": base64_fixtures.glued_unpadded(raw, 3)}[variant]


# The variants whose decoded bytes are not exactly the protected file: a binary trailer after it, or (unpadded glue) up to
# two bytes of filler decoded after it. The first group is always a threshold match; the second is exact only if no filler byte
# was decoded.
THRESHOLD_VARIANTS = {"urlsafe", "php", "dotnet"}
SHIFTED = {"glued1": 1, "glued2": 2, "glued3": 3, "uglued1": 1, "uglued2": 2, "uglued3": 3}


def test_every_encoded_variant_is_allowed_by_v3_and_blocked_by_v4_with_the_right_reason_and_span(system):
    register_protected(system)
    add_canary(system)
    use_v3(system)
    gap = {name: scan(system, data) for name, (data, _) in FIXTURES.items()}
    use_v4(system)
    report = {}
    for name, (data, info) in FIXTURES.items():
        assert outcome(gap[name]) == ("ALLOW", "NO_QUALIFYING_MATCH"), name        # the gap: v3 does not see inside base64
        result = scan(system, data)
        if info["kind"] == "benign":
            assert outcome(result) == ("ALLOW", "NO_QUALIFYING_MATCH") and not decoded(result), name
            continue
        assert result.decision.outcome == "BLOCK" and result.release_authorized is False, name
        segments = segment_entries(result)
        assert segments, name
        first = segments[0]
        text = data[first.encoding.encoded_span[0]:first.encoding.encoded_span[1]].replace(b"\r", b"").replace(b"\n", b"")
        assert text == expected_text(name), name                                   # the span is the encoded text
        if info["kind"] == "canary":
            assert result.decision.reason == "CANARY_TOKEN_MATCHED" and first.profile_id == CANARY, name
            assert len(first.matches) == 1 and first.matches[0].matched_bytes == 31
            assert first.matches[0].intervals[0][1] - first.matches[0].intervals[0][0] == 31
            report[name] = {"decoded": first.encoding.decoded_length, "matched": 31, "reason": result.decision.reason}
            continue
        # protected files: exact for the plain encodings, a threshold match for the URL-safe one (it has a binary trailer)
        if info["variant"] in THRESHOLD_VARIANTS:
            expected = "BLOCK_THRESHOLD_MET"
        elif info["variant"].startswith("uglued"):
            # exact when no filler byte was decoded after the file
            expected = "EXACT_PROTECTED_FILE" if first.encoding.decoded_length == len(source_bytes(info["source"])) else "BLOCK_THRESHOLD_MET"
            assert 0 <= first.encoding.decoded_length - len(source_bytes(info["source"])) <= 2, name
        else:
            expected = "EXACT_PROTECTED_FILE"
        assert result.decision.reason == expected, name
        fixed = next(e for e in segments if e.profile_id == FIXED)
        best = max(m.matched_bytes for m in fixed.matches)
        assert best >= 1024 and first.encoding.decoded_length >= best, name        # above the default threshold
        assert first.encoding.depth == (2 if info["variant"] == "double" else 1)
        assert first.encoding.variant == ("url-safe" if info["variant"] == "urlsafe" else "standard")
        assert first.encoding.shift == SHIFTED.get(info["variant"], 0), name
        assert first.encoding.occurrences == 1 and first.encoding.aggregate is False
        content = next((e for e in segments if e.profile_id == CDC), None)
        report[name] = {"decoded": first.encoding.decoded_length, "matched_fixed": best, "matched_cdc": max(
            (m.matched_bytes for m in content.matches), default=0) if content else 0, "reason": result.decision.reason}
    assert len(report) == 7 * 16
    path = os.environ.get("ROOTSENTINEL_T3_REPORT")
    if path:
        Path(path).write_text(json.dumps(report, indent=1, sort_keys=True), encoding="utf-8")


def test_inner_reasons_for_the_threshold_and_content_defined_rules(system):
    add(system, "protected-only", PLAIN["protected"])
    add(system, "synthetic-source-sample", source_sample())
    use_v4(system)
    embedded = scan(system, b64(PLAIN["aligned_embedding"]))
    assert outcome(embedded) == ("BLOCK", "BLOCK_THRESHOLD_MET")                   # not exact: the file is only inside the upload
    assert embedded.decision.qualifying_versions and max(m.matched_bytes for e in segment_entries(embedded) for m in e.matches) >= 8192
    shifted = scan(system, b"## " + b64(b"!" + source_sample()) + b" ##")
    assert outcome(shifted) == ("BLOCK", "CDC_THRESHOLD_MET")                      # a shifted copy: only content-defined chunks match
    assert {e.profile_id for e in segment_entries(shifted)} == {CDC}
    assert max(m.matched_bytes for e in segment_entries(shifted) for m in e.matches) >= 2048


def test_block_disabled_keeps_the_v3_meaning_exact_and_canary_still_block_but_thresholds_do_not(system):
    add(system, "protected-only", PLAIN["protected"])
    add_canary(system)
    use_v4(system, block_enabled=False)
    assert outcome(scan(system, b64(PLAIN["protected"]))) == ("BLOCK", "EXACT_PROTECTED_FILE")
    assert outcome(scan(system, b64(PLAIN["aligned_embedding"]))) == ("ALLOW", "NO_QUALIFYING_MATCH")
    assert outcome(scan(system, b64(base64_fixtures.synthetic_decoy()))) == ("BLOCK", "CANARY_TOKEN_MATCHED")


def test_an_encoded_canary_ignores_thresholds_and_a_revoked_or_unknown_one_is_allowed(system):
    add_canary(system)
    use_v4(system, threshold=10485760, cdc_threshold=10485760, block_enabled=False)
    assert outcome(scan(system, b"note: " + b64(base64_fixtures.SYNTHETIC_TOKEN.encode()) + b"\n")) == ("BLOCK", "CANARY_TOKEN_MATCHED")
    other = b"RSC1-AAAAAAAAAAAAAAAAAAAAAAAAAA"
    assert outcome(scan(system, b64(other))) == ("ALLOW", "NO_QUALIFYING_MATCH")
    _, db, _, _ = system
    from sqlalchemy import update
    from app.db import now
    from app.models import CanaryToken
    with db.transaction() as s:
        s.execute(update(CanaryToken).values(revoked_at=now()))
    assert outcome(scan(system, b64(base64_fixtures.SYNTHETIC_TOKEN.encode()))) == ("ALLOW", "NO_QUALIFYING_MATCH")


def test_a_canary_in_any_layer_beats_an_exact_match_in_the_upload(system):
    add(system, "protected-only", PLAIN["protected"])
    add_canary(system)
    use_v4(system)
    both = PLAIN["protected"] + b"\n" + b64(base64_fixtures.synthetic_decoy())
    result = scan(system, both)
    assert outcome(result) == ("BLOCK", "CANARY_TOKEN_MATCHED")
    assert result.decision.qualifying_versions                                     # the asset versions that qualified are still listed
    plain_only = scan(system, PLAIN["protected"] + b"\n" + b64(b"unrelated " * 20))
    assert outcome(plain_only) == ("BLOCK", "BLOCK_THRESHOLD_MET")                 # the upload's own result is v3's, unchanged


def test_benign_encoded_content_stays_allowed_and_leaves_no_decoded_evidence(system):
    register_protected(system)
    add_canary(system)
    use_v4(system)
    for name, (data, info) in FIXTURES.items():
        if info["kind"] == "benign":
            result = scan(system, data)
            assert outcome(result) == ("ALLOW", "NO_QUALIFYING_MATCH") and not decoded(result), name
    mixed = scan(system, b"hello\n" + b64(os.urandom(500)) + b"\n" + b"0" * 40 + b"\n" + b"A" * 3000)
    assert outcome(mixed) == ("ALLOW", "NO_QUALIFYING_MATCH")


def test_malformed_truncated_and_mixed_input_is_scanned_without_a_crash(system):
    register_protected(system)
    use_v4(system)
    std = b64(PLAIN["protected"])
    for data in (std[:-5], std[:3000] + b"==" + std[3000:], std[:4000] + b"-_" + std[4000:], b"=" * 5000,
                 os.urandom(3000), std.replace(b"A", b"!", 9), b"\x00" * 99 + std[:200]):
        result = scan(system, data)
        assert result.decision.outcome in {"ALLOW", "BLOCK"}
    assert outcome(scan(system, std[:-5])) == ("BLOCK", "BLOCK_THRESHOLD_MET")      # a truncated copy still shows its prefix


def test_depth_three_is_not_decoded_a_documented_limitation(system):
    register_protected(system, ("protected",))
    use_v4(system)
    assert outcome(scan(system, b64(b64(PLAIN["protected"])))) == ("BLOCK", "EXACT_PROTECTED_FILE")     # depth two
    assert outcome(scan(system, b64(b64(b64(PLAIN["protected"]))))) == ("ALLOW", "NO_QUALIFYING_MATCH")  # depth three: not searched


# ---------------------------------------------------------------------------------------------- thresholds are not summed
def small_asset(system):
    """An asset of four distinct 1,024-byte chunks, so each piece of a split upload is one aligned chunk."""
    add(system, "four-blocks", b"".join(BLOCKS[:4]))


def test_thresholds_are_never_summed_between_the_upload_and_a_decoded_layer(system):
    small_asset(system)
    use_v4(system, threshold=4096, cdc_threshold=10485760)
    plain_half = BLOCKS[0] + BLOCKS[1]                                              # 2,048 matched bytes in the upload itself
    encoded_half = b64(BLOCKS[2] + BLOCKS[3])                                       # 2,048 matched bytes inside base64
    assert outcome(scan(system, plain_half + b"\n" + encoded_half)) == ("ALLOW", "NO_QUALIFYING_MATCH")   # 4,096 in total: not summed
    assert outcome(scan(system, b"".join(BLOCKS[:3]) + BLOCKS[0])) == ("BLOCK", "BLOCK_THRESHOLD_MET")    # one layer reaching it does
    assert outcome(scan(system, b64(b"".join(BLOCKS[:3]) + BLOCKS[0]))) == ("BLOCK", "BLOCK_THRESHOLD_MET")


def test_thresholds_are_never_summed_between_depths(system):
    small_asset(system)
    use_v4(system, threshold=3072, cdc_threshold=10485760)
    depth_one = [b64(BLOCKS[0]), b64(BLOCKS[1])]                                    # 2,048 at depth one
    depth_two = b64(b64(BLOCKS[2]))                                                 # 1,024 at depth two
    result = scan(system, b"\n".join([*depth_one, depth_two]))
    assert outcome(result) == ("ALLOW", "NO_QUALIFYING_MATCH")                      # 3,072 across depths: not summed
    assert not aggregate_entries(result) or all(e.encoding.depth in (1, 2) and
                                               max(m.matched_bytes for m in e.matches) < 3072 for e in aggregate_entries(result))
    at_one = scan(system, b"\n".join([b64(BLOCKS[0]), b64(BLOCKS[1]), b64(BLOCKS[2])]))
    assert outcome(at_one) == ("BLOCK", "BLOCK_THRESHOLD_MET")                      # 3,072 at one depth does


# ---------------------------------------------------------------------------------------------- the split attack
def pieces(parts, separator=b"\n"):
    return separator.join(b64(p) for p in parts)


@pytest.mark.parametrize("separator", [b"\n", b" ", b", ", b'"\n"'])
def test_a_file_split_into_pieces_each_below_threshold_is_blocked_by_the_depth_aggregate(system, separator):
    add(system, "protected-file", PLAIN["protected"])
    use_v3(system, threshold=4096, cdc_threshold=10485760)
    upload = pieces(BLOCKS, separator)                                              # eight pieces of 1,024 bytes, each encoded alone
    assert outcome(scan(system, upload)) == ("ALLOW", "NO_QUALIFYING_MATCH")        # v3: it cannot see them
    use_v4(system)
    result = scan(system, upload)
    assert outcome(result) == ("BLOCK", "BLOCK_THRESHOLD_MET")
    assert result.decision.qualifying_versions
    aggregate = next(e for e in aggregate_entries(result) if e.profile_id == FIXED)
    assert (aggregate.encoding.depth, aggregate.encoding.occurrences, aggregate.encoding.encoded_span) == (1, 8, None)
    assert aggregate.matches[0].matched_bytes == 8192 and aggregate.matches[0].intervals == []
    assert all(max(m.matched_bytes for m in e.matches) <= 1024 for e in segment_entries(result))   # no single piece qualifies


def test_the_same_pieces_with_one_missing_stay_below_the_threshold(system):
    add(system, "protected-file", PLAIN["protected"])
    use_v4(system, threshold=4096, cdc_threshold=10485760)
    assert outcome(scan(system, pieces(BLOCKS[:3]))) == ("ALLOW", "NO_QUALIFYING_MATCH")        # 3,072 < 4,096
    assert outcome(scan(system, pieces(BLOCKS[:4]))) == ("BLOCK", "BLOCK_THRESHOLD_MET")        # 4,096 reaches it
    seven = pieces([b for i, b in enumerate(BLOCKS) if i != 3][:3])                              # three pieces again, a gap in the file
    assert outcome(scan(system, seven)) == ("ALLOW", "NO_QUALIFYING_MATCH")


@pytest.mark.parametrize("count,expected", [(3, ("ALLOW", "NO_QUALIFYING_MATCH")), (5, ("BLOCK", "BLOCK_THRESHOLD_MET"))])
@pytest.mark.parametrize("separator", [b"\n", b" "])
def test_one_snippet_repeated_and_encoded_gets_the_decision_v3_gives_the_plain_text(system, count, expected, separator):
    add(system, "protected-file", PLAIN["protected"])
    use_v3(system, threshold=4096, cdc_threshold=10485760)
    plain = scan(system, BLOCKS[0] * count)                                         # v3 counts every position that matches
    assert outcome(plain) == expected
    use_v4(system)
    result = scan(system, pieces([BLOCKS[0]] * count, separator))
    assert outcome(result) == outcome(plain)
    total = sum(m.matched_bytes for e in aggregate_entries(result) if e.profile_id == FIXED for m in e.matches)
    assert total == 1024 * count == sum(m.matched_bytes for m in plain.detection.matches)   # the same count as the plain text
    singles = segment_entries(result)
    assert len([e for e in singles if e.profile_id == FIXED]) == 1                   # identical segments are one entry
    assert next(e for e in singles if e.profile_id == FIXED).encoding.occurrences == count


def test_a_split_content_defined_match_is_closed_the_same_way(system):
    add(system, "synthetic-source-sample", source_sample())
    chunks = cdc_chunks(source_sample())
    assert len(chunks) >= 3
    parts = [source_sample()[c.offset:c.offset + c.length] for c in chunks]
    largest = max(len(p) for p in parts)
    use_v3(system, threshold=10485760, cdc_threshold=largest + 1)
    upload = pieces(parts)
    assert outcome(scan(system, upload)) == ("ALLOW", "NO_QUALIFYING_MATCH")
    use_v4(system)
    result = scan(system, upload)
    assert outcome(result) == ("BLOCK", "CDC_THRESHOLD_MET")
    assert next(e for e in aggregate_entries(result) if e.profile_id == CDC).matches[0].matched_bytes == len(source_sample())


def test_alignment_variants_of_one_run_are_alternatives_not_additions(system):
    small_asset(system)
    use_v4(system, threshold=4096, cdc_threshold=10485760)
    glued = b"x" + b"\n".join([b64(BLOCKS[0]), b"y" + b64(BLOCKS[1]), b"zz" + b64(BLOCKS[2])])
    result = scan(system, glued)                                                     # 3,072 in three glued runs, four variants each
    assert outcome(result) == ("ALLOW", "NO_QUALIFYING_MATCH")
    four = scan(system, b"\n".join([b"x" + b64(BLOCKS[i]) for i in range(4)]))
    assert outcome(four) == ("BLOCK", "BLOCK_THRESHOLD_MET")


def test_an_aggregate_at_depth_two_is_combined_per_depth(system):
    add(system, "protected-file", PLAIN["protected"])
    use_v4(system, threshold=4096, cdc_threshold=10485760)
    upload = b"\n".join(b64(b64(b)) for b in BLOCKS[:5])
    result = scan(system, upload)
    assert outcome(result) == ("BLOCK", "BLOCK_THRESHOLD_MET")
    assert {e.encoding.depth for e in aggregate_entries(result)} == {2}


# ---------------------------------------------------------------------------------------------- evidence trimming
def many_pieces(count):
    return b"\n".join(b64(b"piece %d " % i + BLOCKS[0][:900]) for i in range(count))


def test_more_than_64_decoded_entries_keep_the_first_64_and_count_the_rest(system):
    add(system, "synthetic-protected-sample", protected_sample())
    use_v4(system)
    sample = protected_sample()
    count = 90
    upload = b"\n".join(b64(sample[:1024] + b" copy %d " % i) for i in range(count))
    result = scan(system, upload)
    entries = decoded(result)
    assert len(entries) == rescan_eval.MAX_DECODED_ENTRIES == 64
    assert entries[-1].encoding.omitted_after > 0 and all(e.encoding.omitted_after == 0 for e in entries[:-1])
    assert len(aggregate_entries(result)) >= 1 and entries[0].encoding.aggregate        # aggregates come first and are kept


def test_trimming_the_evidence_never_changes_the_decision(system, monkeypatch):
    small_asset(system)
    use_v4(system, threshold=4096, cdc_threshold=10485760)
    # Seventy runs of four distinct chunks, glued to one to three characters: many segments, a few distinct contents.
    upload = b"\n".join(b"x" * (i % 3 + 1) + b64(BLOCKS[i % 4]) for i in range(70))
    full = scan(system, upload)
    shown = len(decoded(full))
    monkeypatch.setattr(rescan_eval, "MAX_DECODED_ENTRIES", 2)
    trimmed = scan(system, upload)
    assert outcome(trimmed) == outcome(full) == ("BLOCK", "BLOCK_THRESHOLD_MET")
    assert trimmed.decision.qualifying_versions == full.decision.qualifying_versions
    assert len(decoded(trimmed)) == 2 < shown
    assert decoded(trimmed)[-1].encoding.omitted_after == shown - 2
    # and when the trimmed entries would have held the only qualifying layer, the decision still stands
    only = scan(system, b64(b"".join(BLOCKS[:3]) + BLOCKS[0]))
    monkeypatch.setattr(rescan_eval, "MAX_DECODED_ENTRIES", 1)
    assert outcome(scan(system, b64(b"".join(BLOCKS[:3]) + BLOCKS[0]))) == outcome(only) == ("BLOCK", "BLOCK_THRESHOLD_MET")


# ---------------------------------------------------------------------------------------------- the bound
def test_exceeding_the_decoder_bound_blocks_with_its_own_reason_and_never_allows(system, monkeypatch):
    register_protected(system, ("protected",))
    use_v4(system, block_enabled=False)
    monkeypatch.setattr(rescan, "budget_for", lambda size: 100)
    result = scan(system, b64(b"harmless text " * 40))
    assert outcome(result) == ("BLOCK", "RESCAN_LIMIT_EXCEEDED") and result.decision.qualifying_versions == []
    assert not decoded(result)
    assert outcome(scan(system, b"no encoded content at all, just text")) == ("ALLOW", "NO_QUALIFYING_MATCH")
    use_v4(system, block_enabled=True)
    # a block of the upload's own is kept: the bound only decides when nothing else did
    assert outcome(scan(system, PLAIN["protected"] + b"\n" + b64(b"harmless text " * 40))) == ("BLOCK", "BLOCK_THRESHOLD_MET")


def test_the_real_budget_is_far_above_honest_content():
    assert rescan.budget_for(2 * 1024 * 1024) == 6 * 2 * 1024 * 1024 + (1 << 20)
    data = b64(os.urandom(200000))
    assert sum(len(s.data) for s in rescan.decode_layers(b"xy" + data)) < rescan.budget_for(len(data))


# ---------------------------------------------------------------------------------------------- rules without a rescan
def test_v4_without_a_rescan_is_indeterminate_never_allow(system):
    from app.schemas import DetectionView, ManifestView
    use_v4(system)
    view = scan(system, b"abc")
    _, db, _, _ = system
    from app.policy import active_policy
    from app.models import RegistryState
    with db.transaction() as s:
        policy = policy_view(active_policy(s, s.get(RegistryState, 1)))
    assert evaluate(view.detection, policy).outcome == "INDETERMINATE"
    assert evaluate(view.detection, policy, rescan=rescan_eval.EMPTY).outcome == "ALLOW"
    assert evaluate(view.detection, policy, rescan=rescan_eval.LIMIT).outcome == "BLOCK"
    assert evaluate(None, policy, rescan=rescan_eval.EMPTY).outcome == "INDETERMINATE"
    assert evaluate(view.detection, policy.model_copy(update={"rule_set": RULE_SET_V3}), rescan=rescan_eval.LIMIT).outcome == "ALLOW"   # v3 does not look at a rescan


# ---------------------------------------------------------------------------------------------- earlier rule sets
def test_rule_sets_v1_to_v3_ignore_base64_and_keep_their_evidence_shape(system):
    register_protected(system, ("protected",))
    add_canary(system)
    for rule_set, key in (("rs-policy-v2", "v2"), (RULE_SET_V3, "v3")):
        use_rule_set(system, rule_set)
        result = scan(system, b64(PLAIN["protected"]) + b"\n" + b64(base64_fixtures.synthetic_decoy()))
        assert outcome(result) == ("ALLOW", "NO_QUALIFYING_MATCH") and not decoded(result), key
        assert "encoding" not in result.model_dump_json()


def test_the_wire_bytes_of_a_v3_scan_are_exactly_what_they_were_before_rs_policy_v4():
    from .golden_v3 import v3_scan_view
    golden = Path(__file__).with_name("golden")
    view = v3_scan_view()
    assert view.model_dump_json() == (golden / "v3_scan_response.json").read_text(encoding="utf-8")
    stored = json.dumps([e.model_dump(mode="json") for e in view.detection.profiles if e.profile_id != FIXED], sort_keys=True)
    assert stored == (golden / "v3_evidence_stored.json").read_text(encoding="utf-8")
    assert json.loads(view.model_dump_json())["detection"]["profiles"][0].keys() == {"profile_id", "chunk_count", "matches"}


def test_a_v3_response_over_the_api_has_no_encoding_key_and_a_v4_one_has_it_only_where_decoded(client, login):
    login(client, "admin")
    assert client.post("/api/v1/assets?label=protected", content=PLAIN["protected"], headers={"Content-Type": "application/octet-stream"}).status_code == 201
    active = client.get("/api/v1/policies/active").json()
    for rule_set in (RULE_SET_V3, RULE_SET_V4):
        body = {"threshold": 1024, "block_enabled": True, "expected_version": active["id"], "rule_set": rule_set}
        active = client.post("/api/v1/policies", json=body).json()
        shown = api_scan(client, b64(PLAIN["protected"]))
        keys = {k for e in shown["detection"]["profiles"] for k in e}
        if rule_set == RULE_SET_V3:
            assert "encoding" not in keys and shown["decision"]["outcome"] == "ALLOW"
        else:
            assert shown["decision"] == {"outcome": "BLOCK", "reason": "EXACT_PROTECTED_FILE", "qualifying_versions": shown["decision"]["qualifying_versions"]}
            assert [e["profile_id"] for e in shown["detection"]["profiles"][:3]] == [FIXED, CDC, CANARY]
            assert all("encoding" not in e for e in shown["detection"]["profiles"][:3])
            assert shown["detection"]["profiles"][3]["encoding"]["encoding"] == "base64"
            fetched = client.get(f"/api/v1/scans/{shown['id']}").json()
            assert fetched["detection"]["profiles"] == shown["detection"]["profiles"] and fetched["decision"] == shown["decision"]


# ---------------------------------------------------------------------------------------------- delivery and admin
def test_a_v4_block_never_delivers_cannot_be_released_and_admins_have_no_bypass(client, login, system):
    login(client, "admin")
    assert client.post("/api/v1/assets?label=protected", content=PLAIN["protected"], headers={"Content-Type": "application/octet-stream"}).status_code == 201
    active = client.get("/api/v1/policies/active").json()
    body = {"threshold": 1024, "block_enabled": True, "expected_version": active["id"], "rule_set": RULE_SET_V4}
    assert client.post("/api/v1/policies", json=body).status_code == 201
    login(client, "employee")
    encoded = b64(PLAIN["protected"])
    item = submit(client, encoded).json()
    assert item["state"] == "BLOCKED" and item["reason"] == "EXACT_PROTECTED_FILE" and item["release_eligible"] is False
    assert item["scan"]["release_authorized"] is False
    response = release(client, item["id"])
    assert response.status_code == 409 and encoded not in response.content and PLAIN["protected"] not in response.content
    assert not list(client.app.state.gateway.store.root.iterdir())                   # nothing was kept for delivery
    login(client, "admin")
    assert release(client, item["id"]).status_code == 404                            # no privileged path to the payload
    other = submit(client, b64(base64_fixtures.synthetic_decoy()) + b"\n").json()
    assert other["state"] == "ALLOWED"                                               # no canary registered: unrelated content passes
    assert release(client, other["id"]).status_code in {200, 201}
    assert release(client, other["id"]).status_code in {404, 409}                    # single use


def test_a_blocked_encoded_canary_is_chained_with_its_reason_and_the_encoding_is_not_in_the_chain(client, login, system):
    login(client, "admin")
    created = client.post("/api/v1/canaries", json={"label": "finance-decoy"}).json()
    active = client.get("/api/v1/policies/active").json()
    client.post("/api/v1/policies", json={"threshold": 1024, "block_enabled": True, "expected_version": active["id"], "rule_set": RULE_SET_V4})
    login(client, "employee")
    item = submit(client, b"memo: " + b64(created["token"].encode()) + b"\n").json()
    assert item["state"] == "BLOCKED" and item["reason"] == "CANARY_TOKEN_MATCHED"
    kinds = {e["kind"]: e for _, e in events(system[1])}
    assert kinds["DECISION_BLOCKED"]["details"]["reason"] == "CANARY_TOKEN_MATCHED"
    text = json.dumps(kinds)
    assert "base64" not in text and created["token"] not in text and b64(created["token"].encode()).decode() not in text


# ---------------------------------------------------------------------------------------------- no content leaks
def test_decoded_bytes_appear_in_no_log_audit_event_response_or_table(client, login, system, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    marker = b"MARKER-DECODED-ONLY-4e1d9c7a" * 40
    login(client, "admin")
    assert client.post("/api/v1/assets?label=marked", content=marker, headers={"Content-Type": "application/octet-stream"}).status_code == 201
    active = client.get("/api/v1/policies/active").json()
    client.post("/api/v1/policies", json={"threshold": 1024, "block_enabled": True, "expected_version": active["id"], "rule_set": RULE_SET_V4})
    login(client, "employee")
    seen = [submit(client, b64(marker)), client.post("/api/v1/scans", content=b64(marker), headers={"Content-Type": "application/octet-stream"})]
    login(client, "admin")
    seen.append(client.get("/api/v1/incidents"))
    out = capsys.readouterr()
    haystack = "\n".join([caplog.text, out.out, out.err, table_dump(system[1]), json.dumps([e for _, e in events(system[1])]),
                          *(r.text for r in seen)])
    assert "BLOCKED" in haystack or "BLOCK" in haystack
    assert marker[:30].decode() not in haystack and "MARKER-DECODED-ONLY" not in haystack


# ---------------------------------------------------------------------------------------------- bootstrap activation
def test_policy_four_is_activated_once_and_only_from_the_systems_policy_three(system):
    from app import bootstrap
    from app.audit import AuditService, KeyRing
    from app.transparency import SigningKeys
    settings, db, _, _ = system
    audit = AuditService(KeyRing.load(settings.audit_key_file), settings.checkpoint_root, SigningKeys.load(settings.transparency_key_file))
    assert bootstrap.activate_base64_rule_set(db, audit) is False                     # policy 1 is the migration's
    assert bootstrap.activate_rule_set(db, audit) is True
    assert bootstrap.activate_base64_rule_set(db, audit) is False                     # policy 2: v3 comes first
    assert bootstrap.activate_canary_rule_set(db, audit) is True
    assert bootstrap.activate_base64_rule_set(db, audit) is True
    assert bootstrap.activate_base64_rule_set(db, audit) is False                     # once
    from app.models import PolicyVersion
    with db.transaction() as s:
        rows = s.scalars(select(PolicyVersion).order_by(PolicyVersion.number)).all()
        assert [(r.number, r.rule_set) for r in rows] == [(1, "rs-policy-v1"), (2, "rs-policy-v2"), (3, "rs-policy-v3"), (4, "rs-policy-v4")]
        assert rows[3].cdc_threshold == 2048 and rows[3].threshold == rows[2].threshold
    assert [e["kind"] for _, e in events(db)] == ["POLICY_CHANGED"] * 3


def test_an_administrators_choice_is_never_overridden_by_the_activation(system):
    from app import bootstrap
    from app.audit import AuditService, KeyRing
    from app.transparency import SigningKeys
    settings, db, _, _ = system
    audit = AuditService(KeyRing.load(settings.audit_key_file), settings.checkpoint_root, SigningKeys.load(settings.transparency_key_file))
    assert bootstrap.activate_rule_set(db, audit) and bootstrap.activate_canary_rule_set(db, audit)
    use_rule_set(system, "rs-policy-v2")                                              # an administrator's later policy
    assert bootstrap.activate_base64_rule_set(db, audit) is False
    use_rule_set(system, RULE_SET_V3)                                                 # even the same rule set, written by an administrator
    assert bootstrap.activate_base64_rule_set(db, audit) is False


def test_a_deployment_on_policy_two_gains_policies_three_and_four_with_one_event_each(system):
    """The freeze deploy: the live database is on policy 2 (v2) with its seeds, and gains the synthetic canary and
    policies 3 and 4: audit sequence plus three (one CANARY_CREATED, two POLICY_CHANGED)."""
    from app import bootstrap
    from app.audit import AuditService, KeyRing
    from app.transparency import SigningKeys
    settings, db, _, _ = system
    audit = AuditService(KeyRing.load(settings.audit_key_file), settings.checkpoint_root, SigningKeys.load(settings.transparency_key_file))
    assert bootstrap.activate_rule_set(db, audit)
    before = len(events(db))
    assert bootstrap.seed_synthetic_canary(db, audit)
    assert bootstrap.activate_canary_rule_set(db, audit) and bootstrap.activate_base64_rule_set(db, audit)
    assert [e["kind"] for _, e in events(db)][before:] == ["CANARY_CREATED", "POLICY_CHANGED", "POLICY_CHANGED"]
    assert len(events(db)) - before == 3


# ---------------------------------------------------------------------------------------------- visitors
def test_a_visitor_upload_with_an_encoded_real_asset_does_not_match_and_synthetic_encoded_content_does(start, credentials):
    from app import bootstrap
    from .test_visitor import OCTET, submit as visitor_submit
    env = start()
    assert bootstrap.seed_synthetic_canary(env.db, env.audit) and bootstrap.activate_canary_rule_set(env.db, env.audit)
    assert bootstrap.activate_base64_rule_set(env.db, env.audit)
    admin = env.signed_in("admin", credentials[0])
    secret = b"REAL-LOOKING-CONFIDENTIAL-" * 100
    assert admin.post("/api/v1/assets?label=not-synthetic", content=secret, headers=OCTET).status_code == 201
    real_canary = admin.post("/api/v1/canaries", json={"label": "real-decoy"}).json()
    employee = env.signed_in("employee", credentials[0])
    assert visitor_submit(employee, b64(secret)).json()["state"] == "BLOCKED"        # a real user is protected against the encoded copy
    assert visitor_submit(employee, b64(real_canary["token"].encode())).json()["reason"] == "CANARY_TOKEN_MATCHED"
    visitor = env.visitor()
    seen = visitor_submit(visitor, b64(secret)).json()
    assert seen["state"] == "ALLOWED" and seen["scan"]["detection"]["matches"] == []
    assert not [e for e in seen["scan"]["detection"]["profiles"] if e.get("encoding")]
    seen_canary = visitor_submit(env.visitor(), b64(real_canary["token"].encode())).json()
    assert seen_canary["state"] == "ALLOWED"                                            # no oracle for a real canary either
    synthetic = visitor_submit(env.visitor(), base64_fixtures.visitor_fixture()).json()
    assert synthetic["state"] == "BLOCKED" and synthetic["reason"] == "EXACT_PROTECTED_FILE"
    assert any(e.get("encoding") for e in synthetic["scan"]["detection"]["profiles"])
    canary = visitor_submit(env.visitor(), b64(base64_fixtures.synthetic_decoy())).json()
    assert canary["state"] == "BLOCKED" and canary["reason"] == "CANARY_TOKEN_MATCHED"
    assert visitor.post(f"/api/v1/transfers/{synthetic['id']}/release").status_code in {403, 404, 409, 429}
