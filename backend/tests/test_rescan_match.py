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

from .rescan_support import FIXTURES, PLAIN, add, add_canary, register_protected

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
            assert _fixed_profile(fixed, len(layer.fixed)) == extended.profiles[0]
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
