"""Canary tokens: token format and hashing, migration 0008, the API, rule set rs-policy-v3 and its visitor scope."""
import base64
from hashlib import sha256
import json
import logging
import re
from uuid import uuid4

import pytest
from sqlalchemy import inspect, select, text
from sqlalchemy.exc import DatabaseError

from app import bootstrap, canaries
from app.canaries import (CANARY_ID, MAX_OFFSETS_SHOWN, SYNTHETIC_LABEL, SYNTHETIC_TOKEN, TOKEN_LENGTH, decoy_document,
                          new_token, synthetic_decoy, token_hash, valid_label)
from app.crypto.cdc import cdc_chunks
from app.errors import DomainError
from app.gateway_models import AuditEvent
from app.models import CanaryToken
from app.policy import RULE_SET_V3, evaluate, policy_view
from app.schemas import DetectionView
from app.synthetic import protected_sample, source_sample

from .test_gateway import release, submit
from .test_profiles import add, evidence, matched, scan, stream, use_rule_set
from .test_visitor import Env, LOCAL, OCTET, start  # noqa: F401  (start is a fixture)

TOKEN_FORMAT = re.compile(r"RSC1-[A-Z2-7]{26}")


# ---------------------------------------------------------------------------------------------- helpers
def create(client, label="finance-decoy"):
    response = client.post("/api/v1/canaries", json={"label": label})
    assert response.status_code == 201, response.text
    return response.json()


def use_v3(client, **values):
    active = client.get("/api/v1/policies/active").json()
    body = {"threshold": active["threshold"], "block_enabled": True, "expected_version": active["id"], "rule_set": RULE_SET_V3, **values}
    response = client.post("/api/v1/policies", json=body)
    assert response.status_code == 201, response.text
    return response.json()


def api_scan(client, data):
    response = client.post("/api/v1/scans", content=data, headers=OCTET)
    assert response.status_code == 201, response.text
    return response.json()


def canary_evidence(result):
    return next(e for e in result["detection"]["profiles"] if e["profile_id"] == CANARY_ID)


def events(db):
    with db.transaction() as s:
        return [(row.id, json.loads(row.canonical)) for row in s.scalars(select(AuditEvent).order_by(AuditEvent.sequence))]


def table_dump(db):
    rows = []
    with db.transaction() as s:
        for table in inspect(db.engine).get_table_names():
            rows.extend(repr(tuple(r)) for r in s.execute(text(f'SELECT * FROM "{table}"')))
    return "\n".join(rows)


@pytest.fixture
def admin(client, login):
    login(client, "admin")
    return client


@pytest.fixture
def v3(admin):
    use_v3(admin)
    return admin


# ---------------------------------------------------------------------------------------------- token and hash
def test_token_format_and_entropy_source(monkeypatch):
    for _ in range(200):
        assert TOKEN_FORMAT.fullmatch(new_token())
    assert len({new_token() for _ in range(500)}) == 500
    asked = []

    def fixed(n):
        asked.append(n)
        return bytes(range(16))
    monkeypatch.setattr(canaries.secrets, "token_bytes", fixed)
    token = new_token()
    assert asked == [16] and token == "RSC1-" + "AAAQEAYEAUDAOCAJBIFQYDIOB4"      # the base32 of 0x00..0x0f, no padding
    assert len(token) == TOKEN_LENGTH == 31


def test_hash_is_domain_separated():
    token = new_token()
    assert token_hash(token) == sha256(b"rootsentinel-canary-v1\x00" + token.encode("ascii")).hexdigest()
    assert token_hash(token) == token_hash(token.encode("ascii"))
    assert token_hash(token) not in {sha256(token.encode()).hexdigest(), sha256(b"rootsentinel-canary-v1" + token.encode()).hexdigest()}


@pytest.mark.parametrize("label,ok", [("finance-decoy", True), ("a", True), ("x" * 64, True), ("x" * 65, False), ("", False), ("two words", False),
                                      ("tab\there", False), ("RSC1", False), ("rsc1", False), ("xRsC1x", False), ("a-rSc1-b", False),
                                      ("under_score.dot-dash", True), ("naïve", False), ("a:b", False)])
def test_label_rules(label, ok):
    assert valid_label(label) is ok


def test_the_token_cannot_reach_an_audit_event_through_the_label(admin):
    before = len(events(admin.app.state.db))
    for label in ("RSC1", "rsc1-" + "A" * 26, new_token(), "My-" + new_token()):
        response = admin.post("/api/v1/canaries", json={"label": label})
        assert response.status_code == 422, label
    assert len(events(admin.app.state.db)) == before


def test_synthetic_constants_match_the_fixture_directory():
    from pathlib import Path
    folder = Path(__file__).resolve().parents[2] / "fixtures" / "canary"
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    data = (folder / "synthetic-canary-v1.txt").read_bytes()
    assert data == synthetic_decoy()
    assert manifest["file_sha256"] == sha256(data).hexdigest() and manifest["file_size"] == len(data)
    assert manifest["token_hash"] == token_hash(SYNTHETIC_TOKEN) and manifest["label"] == SYNTHETIC_LABEL
    assert manifest["token"] == SYNTHETIC_TOKEN and TOKEN_FORMAT.fullmatch(SYNTHETIC_TOKEN)
    assert manifest["rule_set"] == RULE_SET_V3 and manifest["expected"] == {"outcome": "BLOCK", "reason": "CANARY_TOKEN_MATCHED"}


# ---------------------------------------------------------------------------------------------- migration 0008
def test_table_has_no_plaintext_column_and_is_revoke_only(system):
    _, db, actors, _ = system
    columns = {c["name"] for c in inspect(db.engine).get_columns("canary_tokens")}
    assert columns == {"id", "label", "token_hash", "synthetic", "created_by", "created_at", "revoked_at"}
    with db.transaction() as s:
        s.add(CanaryToken(id="c1", label="one", token_hash=token_hash(new_token()), created_by=actors["admin"].id))
        s.add(CanaryToken(id="c2", label="two", token_hash=token_hash(new_token()), created_by=actors["admin"].id))
    forbidden = ["UPDATE canary_tokens SET label = 'changed' WHERE id = 'c1'",
                 "UPDATE canary_tokens SET token_hash = '" + "0" * 64 + "' WHERE id = 'c1'",
                 "UPDATE canary_tokens SET synthetic = true WHERE id = 'c1'",
                 "UPDATE canary_tokens SET created_by = '" + actors["employee"].id + "' WHERE id = 'c1'",
                 "UPDATE canary_tokens SET revoked_at = CURRENT_TIMESTAMP, label = 'changed' WHERE id = 'c1'",   # revoking plus another change
                 "UPDATE canary_tokens SET revoked_at = NULL WHERE id = 'c1'",                                    # not a revocation
                 "DELETE FROM canary_tokens WHERE id = 'c1'"]
    for sql in forbidden:
        with pytest.raises(DatabaseError), db.transaction() as s:
            s.execute(text(sql))
    with db.transaction() as s:
        s.execute(text("UPDATE canary_tokens SET revoked_at = CURRENT_TIMESTAMP WHERE id = 'c1'"))     # NULL to a value, alone: allowed
    for sql in ["UPDATE canary_tokens SET revoked_at = NULL WHERE id = 'c1'",                           # back to NULL
                "UPDATE canary_tokens SET revoked_at = '2030-01-01 00:00:00' WHERE id = 'c1'",           # a second change
                "UPDATE canary_tokens SET label = 'changed' WHERE id = 'c1'",
                "DELETE FROM canary_tokens WHERE id = 'c1'",
                "DELETE FROM canary_tokens WHERE id = 'c2'"]:
        with pytest.raises(DatabaseError), db.transaction() as s:
            s.execute(text(sql))
    with pytest.raises(DatabaseError), db.transaction() as s:                                            # the hash is unique
        s.add(CanaryToken(id="c3", label="dup", token_hash=s.scalar(select(CanaryToken.token_hash).where(CanaryToken.id == "c2")), created_by=actors["admin"].id))


def test_migration_0008_round_trip(system):
    from alembic import command
    settings, db, actors, cfg = system
    command.downgrade(cfg, "0007")
    assert "canary_tokens" not in inspect(db.engine).get_table_names()
    command.upgrade(cfg, "head")
    assert "canary_tokens" in inspect(db.engine).get_table_names()


# ---------------------------------------------------------------------------------------------- API
def test_create_shows_the_token_once_and_never_returns_it_again(admin, caplog):
    caplog.set_level(logging.DEBUG)
    response = admin.post("/api/v1/canaries", json={"label": "finance-decoy"})
    assert response.status_code == 201 and "no-store" in response.headers["cache-control"]
    made = response.json()
    token = made["token"]
    assert TOKEN_FORMAT.fullmatch(token) and made["synthetic"] is False and made["revoked_at"] is None
    assert made["decoy"] == decoy_document("finance-decoy", token) and token in made["decoy"] and made["decoy"].isascii()
    listing = admin.get("/api/v1/canaries")
    assert listing.status_code == 200 and "no-store" in listing.headers["cache-control"]
    item = next(i for i in listing.json()["items"] if i["id"] == made["id"])
    assert set(item) == {"id", "label", "created_at", "revoked_at", "synthetic"}
    assert token not in listing.text and token_hash(token) not in listing.text
    assert admin.post(f"/api/v1/canaries/{made['id']}/revoke").status_code == 200
    db = admin.app.state.db
    # Nowhere it could be kept: not in a table, not in an audit payload, not in a log line.
    for haystack in (table_dump(db), json.dumps([e for _, e in events(db)]), caplog.text):
        assert token not in haystack and token[5:] not in haystack
    assert token_hash(token) in table_dump(db)               # only the hash is stored


def test_roles_and_the_audit_events_of_create_and_revoke(client, login):
    login(client, "analyst")
    assert client.post("/api/v1/canaries", json={"label": "nope"}).status_code == 403
    assert client.get("/api/v1/canaries").status_code == 200
    login(client, "employee")
    assert client.get("/api/v1/canaries").status_code == 403
    login(client, "admin")
    made = create(client, "audited.label")
    assert client.post(f"/api/v1/canaries/{made['id']}/revoke").status_code == 200
    login(client, "analyst")
    assert client.post(f"/api/v1/canaries/{made['id']}/revoke").status_code == 403
    mine = [e for _, e in events(client.app.state.db) if e["resource_id"] == made["id"]]
    assert [e["kind"] for e in mine] == ["CANARY_CREATED", "CANARY_REVOKED"]
    assert all(e["details"] == {"label": "audited.label"} for e in mine)                       # the id is the resource, plus the label
    assert made["token"] not in json.dumps(mine)


def test_revoke_is_idempotent_and_audited_once(admin):
    made = create(admin)
    first = admin.post(f"/api/v1/canaries/{made['id']}/revoke")
    count = len(events(admin.app.state.db))
    second = admin.post(f"/api/v1/canaries/{made['id']}/revoke")
    assert first.status_code == second.status_code == 200 and first.json() == second.json() and first.json()["revoked_at"]
    assert len(events(admin.app.state.db)) == count
    assert admin.post(f"/api/v1/canaries/{uuid4()}/revoke").json()["error"]["code"] == "NOT_FOUND"
    assert len(events(admin.app.state.db)) == count


def test_the_number_of_canaries_is_bounded(admin, monkeypatch):
    monkeypatch.setattr(canaries, "MAX_CANARIES", 2)
    create(admin, "one"), create(admin, "two")
    refused = admin.post("/api/v1/canaries", json={"label": "three"})
    assert refused.status_code == 409 and refused.json()["error"]["code"] == "CANARY_LIMIT"


# ---------------------------------------------------------------------------------------------- detection
def filler(size, seed="canary-filler"):
    return stream(seed, size)


@pytest.mark.parametrize("where", ["offset_0", "end_of_file", "middle_of_large_file", "whole_file"])
def test_a_registered_token_blocks_wherever_it_sits(v3, where):
    token = create(v3)["token"].encode()
    body = filler(1_048_576, "large") if where == "middle_of_large_file" else filler(5000, "short")
    data = {"offset_0": token + body, "end_of_file": body + token, "whole_file": token,
            "middle_of_large_file": body[:524_288] + token + body[524_288 + len(token):]}[where]
    offset = data.index(token)
    result = api_scan(v3, data)
    assert (result["decision"]["outcome"], result["decision"]["reason"]) == ("BLOCK", "CANARY_TOKEN_MATCHED")
    found = canary_evidence(result)["matches"]
    assert len(found) == 1 and found[0]["intervals"] == [[offset, offset + TOKEN_LENGTH]] and found[0]["matched_chunks"] == 1


def test_several_tokens_and_repeats_are_all_reported_by_id(v3):
    one, two = create(v3, "one"), create(v3, "two")
    other = new_token()                                                     # well formed but never registered
    data = b"head " + one["token"].encode() + b" mid " + two["token"].encode() + b" " + other.encode() + b" " + one["token"].encode() + b" tail"
    result = api_scan(v3, data)
    assert result["decision"]["reason"] == "CANARY_TOKEN_MATCHED"
    evidence_ = canary_evidence(result)
    by_id = {m["asset_id"]: m for m in evidence_["matches"]}
    assert set(by_id) == {one["id"], two["id"]} and [m["asset_id"] for m in evidence_["matches"]] == sorted(by_id)
    assert by_id[one["id"]]["matched_chunks"] == 2 and len(by_id[one["id"]]["intervals"]) == 2 and by_id[two["id"]]["matched_chunks"] == 1
    assert evidence_["chunk_count"] == 3                                    # distinct well formed candidates seen
    assert data.index(other.encode()) not in {i[0] for m in by_id.values() for i in m["intervals"]}


# Fixed (token label, filler seed) pairs. Whether a token crosses a chunk boundary depends on its bytes, and about 2 random tokens in
# 100 have no crossing placement on any one filler, so a random token would fail this test at random. Each token is derived from its
# label and each pair was chosen once (the first of four candidate seeds with at least 5 crossing placements), so the precondition
# below holds every time and the test judges the detection and nothing else.
STRADDLE_PAIRS = [("straddle-token-1", "straddle-b"), ("straddle-token-2", "straddle"), ("straddle-token-3", "straddle"),
                  ("straddle-token-4", "straddle-b"), ("straddle-token-5", "straddle"), ("straddle-token-6", "straddle")]


def derived_token(label):
    """RSC1- plus the base32 of the first 128 bits of SHA-256(label): a well formed token that is the same on every run."""
    return "RSC1-" + base64.b32encode(sha256(label.encode("ascii")).digest()[:16]).decode("ascii").rstrip("=")


@pytest.mark.parametrize("label,seed", STRADDLE_PAIRS, ids=[label for label, _ in STRADDLE_PAIRS])
def test_a_token_that_straddles_a_content_defined_chunk_boundary_is_found(v3, monkeypatch, label, seed):
    monkeypatch.setattr(canaries, "new_token", lambda: derived_token(label))
    token = create(v3)["token"].encode()
    assert token.decode() == derived_token(label)
    base = filler(30_000, seed)
    for position in range(200, 6000, 7):
        data = base[:position] + token + base[position + len(token):]
        if any(position < c.offset < position + len(token) for c in cdc_chunks(data)):
            break
    else:
        pytest.fail(f"precondition: no placement of token {label!r} on filler {seed!r} crosses a chunk boundary; pick another pair")
    assert any(position < c.offset < position + len(token) for c in cdc_chunks(data))
    result = api_scan(v3, data)
    assert result["decision"]["reason"] == "CANARY_TOKEN_MATCHED"
    assert canary_evidence(result)["matches"][0]["intervals"] == [[position, position + len(token)]]


def test_revoked_lookalike_and_altered_tokens_do_not_match(v3):
    made = create(v3)
    token = made["token"]
    altered = token[:-2] + ("B" if token[-2] != "B" else "C") + token[-1]
    for text_ in (new_token(), altered, token.lower(), token[:-1], "RSC1-" + "A" * 26):
        result = api_scan(v3, b"note " + text_.encode() + b" end")
        assert result["decision"]["outcome"] == "ALLOW", text_
        assert canary_evidence(result)["matches"] == []
    assert api_scan(v3, token.encode())["decision"]["reason"] == "CANARY_TOKEN_MATCHED"
    assert v3.post(f"/api/v1/canaries/{made['id']}/revoke").status_code == 200
    revoked = api_scan(v3, b"x" + token.encode())
    assert revoked["decision"]["outcome"] == "ALLOW" and canary_evidence(revoked)["matches"] == []


def test_the_decoy_itself_blocks_and_the_evidence_holds_no_token_and_no_hash(v3):
    made = create(v3)
    result = admin_json = api_scan(v3, made["decoy"].encode())
    assert result["decision"]["reason"] == "CANARY_TOKEN_MATCHED"
    stored = json.dumps(admin_json) + v3.get(f"/api/v1/scans/{result['id']}").text
    assert made["token"] not in stored and token_hash(made["token"]) not in stored and made["token"][5:] not in stored
    assert made["token"] not in table_dump(v3.app.state.db)


def test_the_stored_evidence_is_capped_but_the_count_is_true(v3):
    token = create(v3)["token"].encode()
    result = api_scan(v3, (token + b"\n") * (MAX_OFFSETS_SHOWN + 40))
    match = canary_evidence(result)["matches"][0]
    assert match["matched_chunks"] == MAX_OFFSETS_SHOWN + 40 and len(match["intervals"]) == MAX_OFFSETS_SHOWN


def test_too_many_candidates_fail_closed(v3, monkeypatch):
    monkeypatch.setattr(canaries, "MAX_CANDIDATES", 5)
    data = b"\n".join(new_token().encode() for _ in range(6))
    response = v3.post("/api/v1/scans", content=data, headers=OCTET)
    assert response.status_code == 503 and response.json()["error"]["code"] == "EVIDENCE_LIMIT"


# ---------------------------------------------------------------------------------------------- rule sets
def test_v1_and_v2_decisions_do_not_look_at_canaries(admin, system):
    token = create(admin)["token"].encode()
    data = b"before " + token + b" after"
    v1 = api_scan(admin, data)
    assert (v1["decision"]["outcome"], v1["decision"]["reason"]) == ("ALLOW", "NO_QUALIFYING_MATCH")
    assert [e["profile_id"] for e in v1["detection"]["profiles"]] == ["rs-fixed-sha256-v1"]
    active = admin.get("/api/v1/policies/active").json()
    assert admin.post("/api/v1/policies", json={"threshold": active["threshold"], "block_enabled": True, "expected_version": active["id"],
                                                "rule_set": "rs-policy-v2"}).status_code == 201
    v2 = api_scan(admin, data)
    assert (v2["decision"]["outcome"], v2["decision"]["reason"]) == ("ALLOW", "NO_QUALIFYING_MATCH")
    assert [e["profile_id"] for e in v2["detection"]["profiles"]] == ["rs-fixed-sha256-v1", "rs-cdc-gear-v1"]
    v3_ = use_v3(admin)
    assert v3_["rule_set"] == RULE_SET_V3 and v3_["cdc_threshold"] == 2048
    third = api_scan(admin, data)
    assert [e["profile_id"] for e in third["detection"]["profiles"]] == ["rs-fixed-sha256-v1", "rs-cdc-gear-v1", CANARY_ID]
    assert third["decision"]["reason"] == "CANARY_TOKEN_MATCHED"


def test_v3_without_a_canary_decides_exactly_like_v2(system):
    protected = protected_sample()
    add(system, "protected", protected)
    inputs = [protected, b"!" + protected, protected[:1200], b"unrelated synthetic note\n" * 30, b""]
    use_rule_set(system, "rs-policy-v2")
    expected = [scan(system, data).decision for data in inputs]
    use_rule_set(system, RULE_SET_V3)
    actual = [scan(system, data).decision for data in inputs]
    assert actual == expected and any(d.outcome == "BLOCK" for d in actual) and any(d.outcome == "ALLOW" for d in actual)


def test_the_canary_rule_ignores_block_enabled_and_keeps_the_meaning_of_qualifying_versions(system):
    _, db, actors, _ = system
    protected = source_sample()                    # four content-defined chunks: a shifted copy matches in bytes
    version = add(system, "protected", protected)
    use_rule_set(system, RULE_SET_V3, block_enabled=False)
    with db.transaction() as s:
        row = CanaryToken(label="direct", token_hash=token_hash(SYNTHETIC_TOKEN), created_by=actors["admin"].id)
        s.add(row)
        s.flush()
        canary_id = row.id
    # Thresholds are off: the protected copy is allowed, the canary is not.
    assert scan(system, b"!" + protected).decision.outcome == "ALLOW"
    both = scan(system, b"!" + protected + SYNTHETIC_TOKEN.encode())
    only = scan(system, SYNTHETIC_TOKEN.encode())
    assert (both.decision.outcome, both.decision.reason, only.decision.reason) == ("BLOCK", "CANARY_TOKEN_MATCHED", "CANARY_TOKEN_MATCHED")
    assert only.decision.qualifying_versions == [] and both.decision.qualifying_versions == []   # no asset rule qualified
    assert evidence(only, CANARY_ID).matches[0].asset_id == canary_id
    # With thresholds on, the asset rule's versions stay in qualifying_versions, the canary reason takes precedence.
    content = SYNTHETIC_TOKEN.encode() + b"\n" + b"!" + protected
    use_rule_set(system, "rs-policy-v2", block_enabled=True)
    asset_rules = scan(system, content)                     # what the asset rules alone decide about the same bytes
    assert asset_rules.decision.outcome == "BLOCK" and asset_rules.decision.qualifying_versions == [version.id]
    use_rule_set(system, RULE_SET_V3, block_enabled=True)
    mixed = scan(system, content)
    assert (mixed.decision.outcome, mixed.decision.reason) == ("BLOCK", "CANARY_TOKEN_MATCHED")
    assert mixed.decision.qualifying_versions == asset_rules.decision.qualifying_versions == [version.id]
    assert matched(mixed, "rs-cdc-gear-v1") == matched(asset_rules, "rs-cdc-gear-v1") > 0   # the other rules' results stay in the evidence


def test_missing_canary_evidence_is_indeterminate_never_allow(system):
    use_rule_set(system, RULE_SET_V3)
    result = scan(system, b"benign synthetic text\n" * 20)
    assert result.decision.outcome == "ALLOW"
    _, db, _, _ = system
    from app.models import PolicyVersion, RegistryState
    from app.policy import active_policy
    with db.transaction() as s:
        policy = policy_view(active_policy(s, s.get(RegistryState, 1)))
    stripped = result.detection.model_copy(update={"profiles": [e for e in result.detection.profiles if e.profile_id != CANARY_ID]})
    assert evaluate(stripped, policy).outcome == "INDETERMINATE"
    assert evaluate(stripped, policy.model_copy(update={"rule_set": "rs-policy-v2"})).outcome == "ALLOW"
    broken = policy.model_copy(update={"cdc_threshold": None})
    assert evaluate(result.detection, broken).outcome == "INDETERMINATE"


# ---------------------------------------------------------------------------------------------- BLOCK, release, audit
def test_a_canary_block_never_delivers_and_admins_have_no_bypass(v3, login, caplog):
    caplog.set_level(logging.DEBUG)
    token = create(v3)["token"].encode()
    data = b"Confidential worksheet\n" + token + b"\n"
    for role in ("employee", "admin"):
        login(v3, role)
        item = submit(v3, data).json()
        assert item["state"] == "BLOCKED" and item["reason"] == "CANARY_TOKEN_MATCHED" and item["scan"]["decision"]["reason"] == "CANARY_TOKEN_MATCHED"
        attempt = release(v3, item["id"])
        assert attempt.status_code in {403, 404, 409} and token not in attempt.content
        assert v3.get(f"/api/v1/transfers/{item['id']}").json()["state"] == "BLOCKED"
    login(v3, "admin")
    use_v3(v3, block_enabled=False)
    item = submit(v3, data).json()
    assert item["state"] == "BLOCKED" and release(v3, item["id"]).status_code in {403, 404, 409}
    assert token.decode() not in caplog.text


def test_the_audit_trail_of_a_canary_block_has_the_events_of_any_block_plus_the_reason(v3):
    token = create(v3)["token"].encode()
    db = v3.app.state.db
    first = submit(v3, token + b" one").json()
    second = submit(v3, b"two " + token).json()
    assert first["state"] == second["state"] == "BLOCKED"
    log = events(db)

    def of(transfer):
        return [e for _, e in log if e["resource_id"] == transfer["id"]]
    assert [e["kind"] for e in of(first)] == ["TRANSFER_SUBMITTED", "SCAN_COMPLETED", "DECISION_BLOCKED", "INCIDENT_CREATED"]
    assert [e["kind"] for e in of(first)] == [e["kind"] for e in of(second)]     # nothing extra per scan
    decision = of(first)[2]
    assert decision["details"]["reason"] == "CANARY_TOKEN_MATCHED" and decision["details"]["state"] == "BLOCKED"
    assert set(decision["details"]) == {"scan_id", "policy_id", "registry_revision", "digest", "size", "state", "expires", "reason"}
    assert token.decode() not in json.dumps(log)
    assert v3.post("/api/v1/audit/verify").json()["valid"] is True
    incident = v3.get(f"/api/v1/incidents/{first['incident_id']}").json()
    assert incident["severity"] == "HIGH"


def test_an_ordinary_block_does_not_carry_a_reason_detail(v3):
    add_response = v3.post("/api/v1/assets?label=Synthetic", content=protected_sample(), headers=OCTET)
    assert add_response.status_code == 201
    item = submit(v3, protected_sample()).json()
    assert item["state"] == "BLOCKED" and item["scan"]["decision"]["reason"] == "EXACT_PROTECTED_FILE"
    decision = [e for _, e in events(v3.app.state.db) if e["resource_id"] == item["id"] and e["kind"] == "DECISION_BLOCKED"][0]
    assert "reason" not in decision["details"]


# ---------------------------------------------------------------------------------------------- bootstrap
def test_bootstrap_registers_the_synthetic_canary_once(system):
    _, db, actors, _ = system
    from app.audit import AuditService, KeyRing
    from app.transparency import SigningKeys
    settings = system[0]
    audit = AuditService(KeyRing.load(settings.audit_key_file), settings.checkpoint_root, SigningKeys.load(settings.transparency_key_file))
    assert bootstrap.seed_synthetic_canary(db, audit) is True and bootstrap.seed_synthetic_canary(db, audit) is False
    with db.transaction() as s:
        rows = s.scalars(select(CanaryToken)).all()
    assert [(r.label, r.synthetic, r.token_hash, r.revoked_at) for r in rows] == [(SYNTHETIC_LABEL, True, token_hash(SYNTHETIC_TOKEN), None)]
    assert [e["kind"] for _, e in events(db)] == ["CANARY_CREATED"]


def test_v3_activation_is_conditional_on_the_untouched_system_policy_2(system):
    from app.audit import AuditService, KeyRing
    from app.transparency import SigningKeys
    settings, db, actors, _ = system
    audit = AuditService(KeyRing.load(settings.audit_key_file), settings.checkpoint_root, SigningKeys.load(settings.transparency_key_file))
    assert bootstrap.activate_canary_rule_set(db, audit) is False            # policy 1 is the migration's: v2 comes first
    assert bootstrap.activate_rule_set(db, audit) is True
    assert bootstrap.activate_canary_rule_set(db, audit) is True
    assert bootstrap.activate_canary_rule_set(db, audit) is False
    use_rule_set(system, "rs-policy-v2")                                      # an administrator's later choice is never overridden
    assert bootstrap.activate_canary_rule_set(db, audit) is False
    kinds = [e["kind"] for _, e in events(db)]
    assert kinds == ["POLICY_CHANGED", "POLICY_CHANGED"]


# ---------------------------------------------------------------------------------------------- visitor mode
@pytest.fixture
def canary_env(start, credentials):  # noqa: F811
    env = start()
    assert bootstrap.seed_synthetic_canary(env.db, env.audit)
    assert bootstrap.activate_canary_rule_set(env.db, env.audit)
    return env


def test_a_visitor_matches_only_the_synthetic_canary(canary_env, credentials):
    env = canary_env
    admin = env.signed_in("admin", credentials[0])
    real = admin.post("/api/v1/canaries", json={"label": "real-decoy"}).json()
    lookalike = new_token()
    visitor = env.visitor()
    one = visitor.post("/api/v1/scans", content=b"memo " + real["token"].encode() + b"\n", headers=OCTET).json()
    two = env.visitor().post("/api/v1/scans", content=b"memo " + lookalike.encode() + b"\n", headers=OCTET).json()
    # No registration oracle: a real token and an unregistered one look the same to a visitor.
    assert (one["decision"], canary_evidence(one)) == (two["decision"], canary_evidence(two))
    assert one["decision"]["outcome"] == "ALLOW" and canary_evidence(one) == {"profile_id": CANARY_ID, "chunk_count": 1, "matches": []}
    synthetic = env.visitor().post("/api/v1/scans", content=synthetic_decoy(), headers=OCTET).json()
    assert (synthetic["decision"]["outcome"], synthetic["decision"]["reason"]) == ("BLOCK", "CANARY_TOKEN_MATCHED")
    assert len(canary_evidence(synthetic)["matches"]) == 1
    # The same bytes from an administrator still match the synthetic canary, and a real token still matches there.
    assert admin.post("/api/v1/scans", content=real["token"].encode(), headers=OCTET).json()["decision"]["reason"] == "CANARY_TOKEN_MATCHED"
    assert admin.post("/api/v1/scans", content=synthetic_decoy(), headers=OCTET).json()["decision"]["reason"] == "CANARY_TOKEN_MATCHED"


def test_a_visitor_transfer_of_the_synthetic_canary_is_blocked_and_audited_like_any_block(canary_env):
    env = canary_env
    visitor = env.visitor()
    before = env.sequence()
    item = visitor.post("/api/v1/transfers?filename=canary.txt", content=synthetic_decoy(),
                        headers={**OCTET, "Idempotency-Key": str(uuid4())}).json()
    assert item["state"] == "BLOCKED" and item["reason"] == "CANARY_TOKEN_MATCHED"
    assert env.sequence() - before == 4                                        # submitted, scan, decision, incident: as for any BLOCK
    assert visitor.post(f"/api/v1/transfers/{item['id']}/release").status_code in {403, 404, 409, 429}
    shown = visitor.get("/api/v1/visitor/audit/events").json()["events"]
    assert any(e["event"]["details"].get("reason") == "CANARY_TOKEN_MATCHED" for e in shown)
    assert synthetic_decoy().decode() not in json.dumps(shown) and SYNTHETIC_TOKEN not in json.dumps(shown)


def test_every_canary_route_is_denied_to_visitors_and_nothing_is_audited(canary_env):
    visitor = canary_env.visitor()
    before = canary_env.sequence()
    for method, path in (("POST", "/api/v1/canaries"), ("GET", "/api/v1/canaries"), ("POST", f"/api/v1/canaries/{uuid4()}/revoke")):
        response = visitor.request(method, path, json={"label": "visitor"} if method == "POST" and path.endswith("canaries") else None)
        assert response.status_code == 403 and response.json()["error"]["code"] == "FORBIDDEN", (method, path)
    assert canary_env.sequence() == before
