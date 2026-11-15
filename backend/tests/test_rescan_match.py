"""The batched matcher of rs-policy-v4: it must give, for every decoded layer, exactly what the per-layer matchers give,
in a number of queries that does not depend on the number of layers."""
import base64
from hashlib import sha256
import math

import pytest
from sqlalchemy import event

from app import canaries, detection, profiles, rescan, rescan_match
from app.crypto import fingerprint_bytes
from app.rescan_eval import _fixed_profile
from app.synthetic import protected_sample, source_sample

from .rescan_support import FIXTURES, PLAIN, add, add_canary, base64_fixtures, register_protected

FIXED, CDC = profiles.FIXED_ID, profiles.CDC_ID


def prepare(system, extra=()):
    register_protected(system)
    add(system, "synthetic-protected-sample", protected_sample())
    add(system, "synthetic-source-sample", source_sample())
    for label, data in extra:
        add(system, label, data)
    add_canary(system)


def layers_of(data_items):
    """Every decoded segment of every item, plus a few plain ones that match, as bytes."""
    out = []
    for data in data_items:
        out.extend(s.data for s in rescan.decode_layers(data))
    return out


def corpus():
    plain = list(PLAIN.values()) + [protected_sample(), source_sample(), b"!" + source_sample(),
                                    source_sample()[:3000] + b"inserted" + source_sample()[3000:],
                                    PLAIN["protected"][1024:3000], canaries.synthetic_decoy(),
                                    b"A" * 5000, PLAIN["protected"] * 3, b"x" * 100]
    encoded = [data for data, _ in FIXTURES.values()]
    return plain + layers_of(encoded)


def test_batched_results_equal_the_per_layer_matchers_on_every_fixture_and_decoded_layer(system):
    _, db, _, _ = system
    prepare(system)
    contents = corpus()
    assert len(contents) > 300
    with db.transaction() as s:
        keys = [rescan_match.layer_keys(data) for data in contents]
        rows = rescan_match.fetch_rows(s, keys)
        matched = 0
        for data, layer in zip(contents, keys):
            existing = detection.detect(s, fingerprint_bytes(data), 0)
            extended = profiles.extend(s, data, existing, (FIXED, CDC))
            fixed = rescan_match.fixed_matches(layer, rows)
            assert fixed == existing.matches, data[:40]
            assert _fixed_profile(fixed, layer.fixed_count) == extended.profiles[0]
            assert rescan_match.cdc_evidence(layer, rows) == extended.profiles[1]
            assert rescan_match.canary_evidence(layer, rows) == canaries.scan(s, data)
            matched += bool(fixed) or bool(extended.profiles[1].matches)
        assert matched > 50           # the comparison is not trivially empty


def test_the_comparison_covers_exact_partial_shifted_repeated_and_canary_layers(system):
    _, db, _, _ = system
    prepare(system)
    with db.transaction() as s:
        shapes = {"exact": PLAIN["protected"], "partial": PLAIN["aligned_partial"], "repeated": PLAIN["protected"] * 3,
                  "embedded": PLAIN["aligned_embedding"], "shifted": b"!" + source_sample(), "canary": canaries.synthetic_decoy()}
        keys = [rescan_match.layer_keys(d) for d in shapes.values()]
        rows = rescan_match.fetch_rows(s, keys)
        seen = {name: (rescan_match.fixed_matches(k, rows), rescan_match.cdc_evidence(k, rows), rescan_match.canary_evidence(k, rows))
                for name, k in zip(shapes, keys)}
    assert any(m.exact for m in seen["exact"][0])
    # aligned_partial is itself registered (an exact match) and is also two blocks of the protected file (a partial one)
    assert any(m.exact for m in seen["partial"][0]) and any(not m.exact and m.matched_bytes == 2048 for m in seen["partial"][0])
    assert max(len(b.outbound_indices) for m in seen["repeated"][0] for b in m.blocks) >= 3
    assert seen["shifted"][1].matches and not seen["shifted"][0]
    assert seen["canary"][2].matches


def count_statements(db, work):
    seen = []

    def record(connection, cursor, statement, parameters, context, many):
        seen.append(statement)
    event.listen(db.engine, "before_cursor_execute", record)
    try:
        work()
    finally:
        event.remove(db.engine, "before_cursor_execute", record)
    return len(seen)


def distinct_layers(count, offset=0):
    return [rescan_match.layer_keys(b"distinct layer %d " % (offset + i) + bytes(20)) for i in range(count)]


def test_the_number_of_queries_does_not_depend_on_the_number_of_layers(system):
    _, db, _, _ = system
    prepare(system)

    def run(count):
        with db.transaction() as s:
            rescan_match.fetch_rows(s, distinct_layers(count))
    small, large = (count_statements(db, lambda n=n: run(n)) for n in (2, 4000))
    if db.engine.dialect.name == "postgresql":
        assert small == large <= 4
    else:
        # SQLite binds at most 900 values per statement: the keys go in batches, still one set per kind.
        assert small <= 3 and large <= 3 * math.ceil(4000 / rescan_match.SQLITE_BINDS)


def test_more_than_65535_keys_are_looked_up_and_still_match(system):
    _, db, _, _ = system
    prepare(system)
    layers = distinct_layers(22000)
    layers += [rescan_match.layer_keys(PLAIN["protected"]), rescan_match.layer_keys(PLAIN["aligned_partial"])]
    keys = {c[2] for k in layers for c in k.fixed} | {k.sha256 for k in layers} | {c[2] for k in layers for c in k.cdc}
    assert len(keys) > 22000
    assert len({c[2] for k in layers for c in k.fixed}) + len({k.sha256 for k in layers}) + len({c[2] for k in layers for c in k.cdc}) > 65535 \
        or len(layers) * 3 > 65535
    with db.transaction() as s:
        rows = rescan_match.fetch_rows(s, layers)
        assert any(m.exact for m in rescan_match.fixed_matches(layers[-2], rows))
        assert rescan_match.fixed_matches(layers[-1], rows)
        assert not any(rescan_match.fixed_matches(k, rows) for k in layers[:50])


def test_a_visitor_scope_matches_the_synthetic_set_only(system):
    _, db, _, _ = system
    prepare(system)
    add_canary(system, "RSC1-AAAAAAAAAAAAAAAAAAAAAAAAAA", synthetic=False)
    from app.models import Asset
    from sqlalchemy import update
    with db.transaction() as s:
        s.execute(update(Asset).where(Asset.label == "synthetic-source-sample").values(synthetic=True))
    contents = [source_sample(), PLAIN["protected"], canaries.synthetic_decoy(), b"ref RSC1-AAAAAAAAAAAAAAAAAAAAAAAAAA end".ljust(64)]
    with db.transaction() as s:
        s.info["synthetic_only"] = True
        keys = [rescan_match.layer_keys(d) for d in contents]
        rows = rescan_match.fetch_rows(s, keys)
        found = [(bool(rescan_match.fixed_matches(k, rows)), bool(rescan_match.cdc_evidence(k, rows).matches),
                  bool(rescan_match.canary_evidence(k, rows).matches)) for k in keys]
        for data, k in zip(contents, keys):                 # and equal to the per-layer path under the same scope
            existing = detection.detect(s, fingerprint_bytes(data), 0)
            assert rescan_match.fixed_matches(k, rows) == existing.matches
            assert rescan_match.canary_evidence(k, rows) == canaries.scan(s, data)
    assert found[0][0] and found[0][1]                     # the synthetic source sample matches
    assert found[1] == (False, False, False)               # a real (non synthetic) protected asset does not
    assert found[2][2]                                     # the synthetic canary matches
    assert found[3][2] is False                            # a real canary does not


def test_small_content_uses_the_same_keys_as_the_profiles_would():
    for size in (1, 24, 511, 512, 513, 1023, 1024, 1025, 3000):
        data = bytes((i * 7 + size) % 251 for i in range(size))
        keys = rescan_match.layer_keys(data)
        fingerprint = fingerprint_bytes(data)
        assert keys.fixed == tuple((c.index, c.length, c.sha256) for c in fingerprint.chunks) and keys.sha256 == fingerprint.manifest.file_sha256
        from app.crypto.cdc import cdc_chunks
        assert keys.cdc == tuple((c.offset, c.length, c.sha256) for c in cdc_chunks(data))
    assert rescan_match.layer_keys(b"z" * 40).fixed[0][2] == sha256(b"z" * 40).hexdigest()


# ---------------------------------------------------------------------------------------------- the key length gate
def layer_results(keys, rows):
    return (rescan_match.fixed_matches(keys, rows), rescan_match.cdc_evidence(keys, rows), rescan_match.canary_evidence(keys, rows))


def test_the_gate_on_and_off_give_identical_results_on_every_fixture_and_decoded_layer(system):
    _, db, _, _ = system
    prepare(system)
    contents = corpus()
    with db.transaction() as s:
        lengths = rescan_match.registered_lengths(s)
        off_keys = [rescan_match.layer_keys(d) for d in contents]
        on_keys = [rescan_match.layer_keys(d, lengths) for d in contents]
        off_rows, on_rows = rescan_match.fetch_rows(s, off_keys), rescan_match.fetch_rows(s, on_keys)
        for data, off, on in zip(contents, off_keys, on_keys):
            assert layer_results(off, off_rows) == layer_results(on, on_rows), data[:40]
        # The gate really removes keys: fewer are hashed and sent, and the counts of chunks stay those of the content.
        assert sum(len(k.fixed) + len(k.cdc) for k in on_keys) < sum(len(k.fixed) + len(k.cdc) for k in off_keys)
        assert all(a.fixed_count == b.fixed_count and a.cdc_count == b.cdc_count for a, b in zip(on_keys, off_keys))


def test_the_registered_length_sets_follow_the_registry_at_once_and_the_visitor_scope(system):
    from sqlalchemy import update
    from app.models import Asset
    _, db, _, _ = system
    add(system, "plain-asset", b"q" * 3000)
    with db.transaction() as s:
        first = rescan_match.registered_lengths(s)
    assert 3000 in first.exact and 1024 in first.fixed and (3000 - 2048) in first.fixed and first.cdc
    add(system, "later-asset", b"r" * 777)
    with db.transaction() as s:
        second = rescan_match.registered_lengths(s)                     # no cross-scan cache: the new asset counts now
        assert 777 in second.exact and 777 in second.fixed
        s.info["synthetic_only"] = True
        assert rescan_match.registered_lengths(s) == rescan_match.Lengths(frozenset(), frozenset(), frozenset())
        s.info.pop("synthetic_only")
        s.execute(update(Asset).where(Asset.label == "later-asset").values(synthetic=True))
        s.info["synthetic_only"] = True
        assert rescan_match.registered_lengths(s).exact == frozenset({777})


def test_a_segment_of_an_unregistered_total_length_still_matches_a_registered_fixed_and_cdc_chunk(system):
    import random
    from app import rescan_eval
    _, db, _, _ = system
    rng = random.Random(77)
    asset_a, asset_b = rng.randbytes(4096), rng.randbytes(6000)
    add(system, "fixed-source", asset_a)
    add(system, "cdc-source", asset_b)
    segment = asset_a[1024:2048] + asset_b                                # one aligned fixed chunk, then a whole other asset
    with db.transaction() as s:
        lengths = rescan_match.registered_lengths(s)
        assert len(segment) not in lengths.exact and len(segment) not in lengths.fixed
        keys = rescan_match.layer_keys(segment, lengths)
        assert keys.sha256 is None                                         # the exact key is gated out ...
        rows = rescan_match.fetch_rows(s, [keys])
        fixed, content, canary = layer_results(keys, rows)
        assert any(not m.exact and m.matched_bytes >= 1024 for m in fixed)  # ... and the fixed chunk still matches
        assert any(m.matched_bytes > 0 for m in content.matches)          # and so does a content-defined chunk
        off = rescan_match.layer_keys(segment)
        assert layer_results(off, rescan_match.fetch_rows(s, [off])) == (fixed, content, canary)
        found = rescan_eval.rescan_upload(s, base64.b64encode(segment), 1)   # and through the whole decode path
        assert found.layers and rescan_eval.rescan_upload(s, base64.b64encode(segment), 1, gate=False) == found


SEED, BASE_CASES, CASES = 20261115, 240, 300      # the last 60 cases use escapes, literal breaks and unpadded glue


def test_gate_on_and_off_agree_on_300_seeded_random_registries_and_encoded_segments(system):
    """Fixed seed, 300 cases (the first 240 as before; the last 60 add escaped base64, literal line breaks and unpadded glue). Each case registers a random set of assets (sizes from a few bytes to several chunks), then
    scans a random encoded upload built from random bytes and from slices of those assets at aligned and unaligned
    positions, with junk, glue, wrapping, double encoding and the synthetic canary. The whole decode path runs with the
    gate on and with it off; the results must be equal, and also equal to the per-layer matchers on every layer."""
    import random
    from sqlalchemy import update
    from app import rescan_eval
    from app.models import Asset
    _, db, _, _ = system
    add_canary(system)
    rng = random.Random(SEED)
    matched_cases = layered = 0
    for case in range(CASES):
        with db.transaction() as s:
            s.execute(update(Asset).values(retired=True))
        sizes = [rng.choice([rng.randint(1, 60), rng.randint(500, 1100), rng.randint(1100, 3300), rng.randint(3300, 9000)])
                 for _ in range(rng.randint(1, 4))]
        assets = [rng.randbytes(size) if rng.random() < 0.7 else (rng.randbytes(40) * (size // 40 + 1))[:size] for size in sizes]
        for number, data in enumerate(assets):
            add(system, f"case-{case}-{number}", data)
        parts = []
        for _ in range(rng.randint(1, 4)):
            kind = rng.random()
            source = rng.choice(assets)
            if kind < 0.3:
                start = rng.choice([0, 1024, 2048]) if len(source) > 1024 else 0
                piece = source[start:start + rng.choice([512, 1024, 2048, len(source)])]
            elif kind < 0.6:
                start = rng.randint(0, max(0, len(source) - 1))
                piece = source[start:start + rng.randint(1, 4000)]
            elif kind < 0.7:
                piece = canaries.synthetic_decoy()
            else:
                piece = rng.randbytes(rng.randint(24, 1500))
            piece = (rng.randbytes(rng.randint(1, 40)) if rng.random() < 0.4 else b"") + piece + rng.randbytes(rng.randint(0, 40))
            text = base64.b64encode(piece)
            if case >= BASE_CASES:
                mode = rng.choice(["php", "dotnet", "pem_literal", "unpadded_glue"])
                if mode == "php":
                    text = base64_fixtures.php_style(text)
                elif mode == "dotnet":
                    text = base64_fixtures.dotnet_style(text)
                elif mode == "pem_literal":
                    text = b'"' + b"\\n".join(text[i:i + 64] for i in range(0, len(text), 64)) + b'"'
                else:
                    text = base64_fixtures.glued_unpadded(piece, rng.randint(1, 3))
                parts.append(text)
                continue
            roll = rng.random()
            if roll < 0.15:
                text = base64.b64encode(text)
            elif roll < 0.3:
                text = b"x" * rng.randint(1, 3) + text
            elif roll < 0.4:
                text = base64.encodebytes(piece)
            parts.append(text)
        upload = rng.choice([b"\n", b" ", b", "]).join(parts)
        with db.transaction() as s:
            on = rescan_eval.rescan_upload(s, upload, 1)
            off = rescan_eval.rescan_upload(s, upload, 1, gate=False)
            assert on == off, (case, len(upload))
            layered += bool(on.layers)
            lengths = rescan_match.registered_lengths(s)
            for segment in rescan.decode_layers(upload):
                keys = rescan_match.layer_keys(segment.data, lengths)
                rows = rescan_match.fetch_rows(s, [keys])
                existing = detection.detect(s, fingerprint_bytes(segment.data), 0)
                extended = profiles.extend(s, segment.data, existing, (FIXED, CDC))
                assert rescan_match.fixed_matches(keys, rows) == existing.matches
                assert rescan_match.cdc_evidence(keys, rows) == extended.profiles[1]
                assert rescan_match.canary_evidence(keys, rows) == canaries.scan(s, segment.data)
                matched_cases += bool(existing.matches or extended.profiles[1].matches)
    assert SEED == 20261115 and CASES >= 200
    assert layered > 60 and matched_cases > 40          # the comparison is not trivially empty
