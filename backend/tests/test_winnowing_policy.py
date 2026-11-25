"""HTTP enforcement, portable migration and transaction tests for winnowing."""
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from random import Random
from threading import Barrier

from alembic import command
import pytest
from sqlalchemy import event, func, select, text, update
from sqlalchemy.exc import DatabaseError

from app import winnowing as win, winnowing_match
from app.errors import DomainError, Indeterminate
from app.gateway_models import AuditEvent
from app.models import Asset, AssetWinnowingDigest, AssetWinnowingProfile, RegistryState
from app.policy import RULE_SET_V4, RULE_SET_V5
from app.registry import add_missing_profiles, register, retire
from app.synthetic import source_sample

from .test_gateway import release, submit
from .test_profiles import OCTET, add, use_rule_set
from .test_visitor import start  # noqa: F401


SOURCE = Random(51801).randbytes(22000)
EXCERPTS = b"-----".join(SOURCE[i:i + 720] for i in range(123, 21000, 1601))


def scan(client, data):
    result = client.post("/api/v1/scans", content=data, headers=OCTET)
    assert result.status_code == 201, result.text
    return result.json()


def test_winnowing_enforces_raw_and_nested_gateway_misses_from_v4(system, client, login):
    asset = add(system, "Protected excerpts", SOURCE)
    use_rule_set(system, RULE_SET_V4)
    login(client)
    nested = b"*" + b64encode(b"*" + b64encode(EXCERPTS) + b"*") + b"*"
    for candidate in (EXCERPTS, nested):
        assert scan(client, candidate)["decision"]["outcome"] == "ALLOW"
    use_rule_set(system, RULE_SET_V5)
    for candidate, depth in ((EXCERPTS, None), (nested, 2)):
        result = submit(client, candidate)
        assert result.status_code == 201, result.text
        transfer = result.json()
        report = transfer["scan"]
        assert transfer["state"] == "BLOCKED" and not transfer["release_eligible"]
        assert report["decision"] == {"outcome": "BLOCK", "reason": "WINNOWING_THRESHOLD_MET",
                                      "qualifying_versions": [asset.id]}
        found = [m for p in report["detection"]["profiles"] if p["profile_id"] == win.PROFILE_ID
                 and (p.get("encoding") or {}).get("depth") == depth for m in p["matches"]]
        assert found and found[0]["distinct_fingerprints"] >= 4 and found[0]["matched_bytes"] >= 2048
        assert client.get(f"/api/v1/scans/{report['id']}").json() == report
        response = release(client, transfer["id"])
        assert response.status_code == 409 and candidate not in response.content


def test_disjoint_decoded_runs_combine_and_same_fingerprint_cannot_satisfy_distinct_threshold(system, client, login):
    add(system, "Disjoint excerpts", SOURCE)
    add(system, "Repeated byte", b"Z" * 4000)
    use_rule_set(system, RULE_SET_V5, threshold=2097152, cdc_threshold=2097152)
    login(client)
    parts = EXCERPTS.split(b"-----")
    wrapped = b".".join(b64encode(part) for part in parts)
    result = scan(client, wrapped)
    assert result["decision"]["reason"] == "WINNOWING_THRESHOLD_MET"
    aggregate = next(p for p in result["detection"]["profiles"]
                     if p["profile_id"] == win.PROFILE_ID and (p.get("encoding") or {}).get("aggregate"))
    assert aggregate["matches"][0]["matched_bytes"] >= 2048 and not aggregate["matches"][0]["intervals"]
    report = scan(client, b"*" + b"Z" * 3000 + b"*")
    matches = next(p["matches"] for p in report["detection"]["profiles"] if p["profile_id"] == win.PROFILE_ID)
    assert matches[0]["matched_bytes"] >= 2048 and matches[0]["distinct_fingerprints"] == 1
    assert report["decision"]["outcome"] == "ALLOW"


def test_benign_unrelated_and_shared_template_corpus(system, client, login):
    rng = Random(381)
    template = b"Common generated template header: fields, status, validation.\n" * 9
    add(system, "Template source", template + rng.randbytes(6000))
    use_rule_set(system, RULE_SET_V5)
    login(client)
    for index in range(8):
        doc = rng.randbytes(8500) if index % 2 else template + rng.randbytes(8500)
        result = scan(client, doc)
        assert result["decision"]["outcome"] == "ALLOW"
        assert result["release_authorized"] is False


def test_migration_leaves_legacy_records_immutable_and_backfill_is_audited_atomic_idempotent(system, client, login, monkeypatch):
    _, db, _, cfg = system
    old = add(system, "Legacy short version", b"short")
    command.downgrade(cfg, "0008")
    command.upgrade(cfg, "head")
    login(client)
    url = f"/api/v1/assets/{old.asset_id}/profiles"
    active = client.get("/api/v1/policies/active").json()
    assert active["rule_set"] == "rs-policy-v1" and "winnowing_threshold" not in active
    change = {"expected_version": active["id"], "rule_set": RULE_SET_V5}
    refusal = client.post("/api/v1/policies", json=change)
    assert refusal.status_code == 409 and refusal.json()["error"]["code"] == "WINNOWING_BACKFILL_REQUIRED"
    assert client.post(url, params={"expected_version": 2}, headers=OCTET, content=b"short").status_code == 409
    assert client.post(url, params={"expected_version": 1}, headers=OCTET, content=b"wrong").status_code == 409
    audit = client.app.state.gateway.audit
    with monkeypatch.context() as broken:
        def fail_audit(*args, **kwargs):
            raise DomainError("AUDIT_UNAVAILABLE", 503)
        broken.setattr(audit, "append", fail_audit)
        assert client.post(url, params={"expected_version": 1}, headers=OCTET, content=b"short").status_code == 503
    with db.transaction() as s:
        assert s.get(AssetWinnowingProfile, old.id) is None
        assert s.get(RegistryState, 1).revision == 1
    with monkeypatch.context() as no_disk:
        def fail_disk(*args, **kwargs):
            raise AssertionError("backfill opened a plaintext file")
        no_disk.setattr("app.intake.tempfile.TemporaryFile", fail_disk)
        for _ in range(2):
            response = client.post(url, params={"expected_version": 1}, headers=OCTET, content=b"short")
            assert response.status_code == 200, response.text
            assert response.json()["profiles"][-1] == {"profile_id": win.PROFILE_ID, "fingerprinted": True, "chunk_count": 0}
    with db.transaction() as s:
        assert s.get(RegistryState, 1).revision == 2
        assert len(s.scalars(select(AuditEvent)).all()) == 1
    policy = client.post("/api/v1/policies", json=change).json()
    assert policy["rule_set"] == RULE_SET_V5 and policy["winnowing_threshold"] == 2048
    assert client.post("/api/v1/policies", json={"expected_version": policy["id"], "rule_set": RULE_SET_V4}).status_code == 201
    assert client.get("/api/v1/policies/history").json()["items"][1] == policy


def test_concurrent_legacy_backfill_respects_global_quota_and_idempotency(system, monkeypatch):
    _, db, actors, cfg = system
    one = add(system, "Legacy one", b"X" * 128)
    two = add(system, "Legacy two", b"Y" * 128)
    command.downgrade(cfg, "0008")
    command.upgrade(cfg, "head")
    monkeypatch.setattr(win, "MAX_REGISTRY_KEYS", 1)
    go = Barrier(2, timeout=5)

    def backfill(item):
        label, data = item
        go.wait()
        try:
            with db.transaction() as s:
                result = add_missing_profiles(s, actors["admin"], label.asset_id, data, 1)
                return "added" if result else "exists"
        except DomainError as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(backfill, ((one, b"X" * 128), (two, b"Y" * 128)))) == [
            "WINNOWING_REGISTRY_LIMIT", "added"]
    with db.transaction() as s:
        version_id = s.scalar(select(AssetWinnowingProfile.version_id))
        assert s.scalar(select(func.count()).select_from(AssetWinnowingDigest)) == 1
    item = (one, b"X" * 128) if version_id == one.id else (two, b"Y" * 128)
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(backfill, (item, item))) == ["exists", "exists"]
    for table in ("asset_winnowing_digests", "asset_winnowing_profiles"):
        with pytest.raises(DatabaseError), db.transaction() as s:
            s.execute(text(f"DELETE FROM {table}"))


def test_active_v5_registration_replacement_retirement_and_failed_quota_are_atomic(system, monkeypatch):
    _, db, actors, _ = system
    use_rule_set(system, RULE_SET_V5)
    old = add(system, "Versioned", SOURCE)
    with db.transaction() as s:
        newer = register(s, actors["admin"], "unused", b"tiny", old.asset_id, 1)
        assert not winnowing_match.missing_current(s)
        assert s.get(AssetWinnowingProfile, newer.id).digest_count == 0
        assert s.get(AssetWinnowingProfile, old.id).digest_count > 0
    monkeypatch.setattr(win, "MAX_VERSION_KEYS", 1)
    with pytest.raises(DomainError, match="WINNOWING_REGISTRY_LIMIT"), db.transaction() as s:
        register(s, actors["admin"], "unused", EXCERPTS, old.asset_id, 2)
    with db.transaction() as s:
        assert s.get(Asset, old.asset_id).current_version == 2 and not winnowing_match.missing_current(s)
        retire(s, actors["admin"], old.asset_id)
        assert not winnowing_match.missing_current(s)


def test_sql_scope_and_candidate_limits(system, monkeypatch):
    asset = add(system, "Private registry row", SOURCE)
    _, db, _, _ = system
    keys = win.fingerprint(SOURCE).spans
    with db.transaction() as s:
        s.execute(update(Asset).where(Asset.id == asset.asset_id).values(synthetic=True))
        assert winnowing_match.candidates(s, keys)
        s.info["synthetic_only"] = True
        assert not winnowing_match.candidates(s, keys)
        s.info.clear()
        for limit in ("MAX_ROWS", "MAX_VERSIONS"):
            with monkeypatch.context() as caps:
                caps.setattr(win, limit, 0)
                with pytest.raises(Indeterminate, match="WINNOWING_LIMIT"):
                    winnowing_match.candidates(s, keys)


def test_visitor_private_flag_refusal_has_no_audit_and_seed_replacement_is_denied(system, start, credentials):
    env = start()
    add(system, "Private registered input", SOURCE)
    use_rule_set(system, RULE_SET_V5)
    visitor = env.visitor()
    assert scan(visitor, EXCERPTS)["decision"]["outcome"] == "ALLOW"
    admin = env.signed_in("admin", credentials[0])
    seed = admin.get("/api/v1/assets", params={"q": "synthetic-source"}).json()["items"][0]
    replacement = admin.post(f"/api/v1/assets/{seed['id']}/versions", params={"expected_version": 1},
                             content=b"private replacement", headers=OCTET)
    assert replacement.status_code == 409 and replacement.json()["error"]["code"] == "SYNTHETIC_ASSET_IMMUTABLE"
    with env.db.transaction() as s:
        s.execute(update(Asset).where(Asset.label == "Private registered input").values(synthetic=True))
    before = env.sequence()
    response = submit(visitor, source_sample())
    assert response.status_code == 503 and response.json()["error"]["code"] == "VISITOR_FIXTURES_UNAVAILABLE"
    assert env.sequence() == before


def test_v5_budget_refusal_and_one_candidate_query(system, client, login, monkeypatch):
    add(system, "Lookup target", SOURCE)
    login(client)
    queries = []
    def record(conn, cursor, query, parameters, context, many):
        if "FROM asset_winnowing_digests" in query:
            queries.append(query)
    event.listen(client.app.state.db.engine, "before_cursor_execute", record)
    use_rule_set(system, RULE_SET_V5)
    try:
        assert scan(client, EXCERPTS)["decision"]["outcome"] == "BLOCK"
        assert len(queries) == 1
    finally:
        event.remove(client.app.state.db.engine, "before_cursor_execute", record)
    monkeypatch.setattr(win, "MAX_BYTES", 383)
    result = scan(client, EXCERPTS)
    assert result["decision"]["outcome"] == "INDETERMINATE" and result["decision"]["reason"] == "WINNOWING_LIMIT"
    transfer = submit(client, EXCERPTS).json()
    assert transfer["state"] == "ERROR" and not transfer["release_eligible"] and release(client, transfer["id"]).status_code == 409
    use_rule_set(system, RULE_SET_V4)
    assert scan(client, EXCERPTS)["decision"]["outcome"] == "ALLOW"


def test_locked_policy_rechecks_a_stale_preparation_hint(system, client, login, monkeypatch):
    add(system, "Prepared target", SOURCE)
    use_rule_set(system, RULE_SET_V5)
    login(client)
    monkeypatch.setattr("app.api.needs_winnowing", lambda _session: False)
    monkeypatch.setattr("app.transfers.needs_winnowing", lambda _session: False)
    assert scan(client, EXCERPTS)["decision"]["reason"] == "WINNOWING_THRESHOLD_MET"
    transfer = submit(client, EXCERPTS).json()
    assert transfer["state"] == "BLOCKED"
    assert transfer["scan"]["decision"]["reason"] == "WINNOWING_THRESHOLD_MET"


def test_v5_canary_precedes_exact_match_and_winnowing_limits(system, client, login, monkeypatch):
    from app.canaries import SYNTHETIC_TOKEN
    from .rescan_support import add_canary

    body = SOURCE + b"*" + b64encode(SYNTHETIC_TOKEN.encode("ascii")) + b"*"
    add(system, "Exact and canary", body)
    add_canary(system)
    use_rule_set(system, RULE_SET_V5, block_enabled=False)
    login(client)
    monkeypatch.setattr(win, "MAX_BYTES", win.GRAM)
    assert scan(client, body)["decision"]["reason"] == "CANARY_TOKEN_MATCHED"
