import pytest

from app import source_fingerprints as source
from app.errors import Indeterminate

from .test_enterprise_transforms import enterprise_client, policy  # noqa: F401
from .test_gateway import release, submit
from .test_profiles import add


ORIGINAL = b"""def calibrate(samples, threshold):
    accepted = []
    running = 0
    for sample in samples:
        if sample > threshold:
            running += (sample * 17) ^ 13
            accepted.append(running // 9)
        elif sample % 7 == 3:
            accepted.append(sample + 81)
    if running > 14 and accepted:
        return {"result": accepted, "checksum": running % 251}
    return {"result": [], "checksum": -1}
"""
RENAMED = (ORIGINAL.replace(b"samples", b"values").replace(b"sample", b"item")
           .replace(b"threshold", b"limit").replace(b"accepted", b"outputs").replace(b"running", b"total")
           .replace(b"    accepted", b"    outputs").replace(b"    outputs = []", b"    # Synthetic note\n    outputs=[]"))


def compare(data, protected=ORIGINAL):
    indexed = source.fingerprint(protected)
    candidate = source.fingerprint(data)
    return source.match(candidate, {window.digest for window in indexed.windows}, indexed.structures), candidate.tokens


def test_comment_format_and_scoped_rename_with_structural_corroboration():
    result, tokens = compare(RENAMED)
    assert result.qualifies(tokens) and result.structural_matches == 1
    assert result.intervals[0][0] == 0 or 0 < result.intervals[0][0] < len(RENAMED)
    assert result.intervals[-1][1] <= len(RENAMED)
    changed, _ = compare(RENAMED.replace(b"^ 13", b"| 11"))
    assert changed.structural_matches == 0


def test_function_copy_and_partial_fragment_have_coverage_guards():
    copy, tokens = compare(b"PUBLIC_SENTINEL = 201\n\n" + RENAMED + b"\nPUBLIC_RESULT = None\n")
    assert copy.qualifies(tokens)
    fragment, tokens = compare(b"\n".join(ORIGINAL.splitlines()[:9]) + b"\n")
    assert fragment.distinct > 0
    diluted, tokens = compare(RENAMED + b"\n" + b"".join(f"public_{i} = {i}\n".encode() for i in range(200)))
    assert not diluted.qualifies(tokens)


@pytest.mark.parametrize("data", [b"def common(result):\n    return result + 1\n",
                                 b"def unrelated(records):\n    for record in records:\n        print(record)\n"])
def test_unrelated_and_short_idioms_do_not_qualify(data):
    common, tokens = compare(data, data)
    assert not common.qualifies(tokens)
    unrelated, tokens = compare(data)
    assert not unrelated.qualifies(tokens)


def test_unsupported_and_malformed_source():
    with pytest.raises(Indeterminate, match="SOURCE_LANGUAGE_UNSUPPORTED"):
        source.fingerprint(ORIGINAL, language="javascript")
    with pytest.raises(Indeterminate, match="SOURCE_INSPECTION_MALFORMED"):
        source.fingerprint(b"def sample(:\n")


def index(client, item, bytes_):
    return client.post(f"/api/v1/assets/{item.asset_id}/profiles/python?expected_version={item.number}",
                       content=bytes_, headers={"content-type": "application/octet-stream"})


def test_backfill_is_idempotent_authenticated_and_matches_via_gateway(system, enterprise_client):
    client = enterprise_client
    item = add(system, "Calibration program", ORIGINAL)
    assert index(client, item, b"Q" + ORIGINAL[1:]).status_code == 409
    indexed = index(client, item, ORIGINAL).json()
    repeated = index(client, item, ORIGINAL).json()
    assert indexed["added"] and not repeated["added"]
    assert repeated["registry_revision"] == indexed["registry_revision"]
    assert policy(client, "rs-policy-v8").status_code == 201

    response = submit(client, RENAMED, filename="calibration.py")
    assert response.is_success, response.text
    transformed = response.json()
    assert (transformed["state"], transformed["reason"]) == ("BLOCKED", "SOURCE_FINGERPRINT_MATCH")
    match = next(profile["matches"][0] for profile in transformed["scan"]["detection"]["profiles"]
                 if profile["profile_id"] == source.PROFILE_ID)
    assert match["source"]["structural_matches"] == 1
    assert release(client, transformed["id"]).status_code == 409

    malformed = submit(client, b"words without a Python statement\r\n", filename="candidate.py").json()
    assert (malformed["state"], malformed["reason"], malformed["release_eligible"]) == (
        "ERROR", "SOURCE_INSPECTION_MALFORMED", False)
    assert release(client, malformed["id"]).status_code == 409

    update = client.post(f"/api/v1/assets/{item.asset_id}/versions?expected_version=1",
                         content=ORIGINAL.replace(b"* 17", b"* 19"), headers={"content-type": "application/octet-stream"})
    assert update.status_code == 201
    stale = submit(client, RENAMED, filename="calibration.py").json()
    assert (stale["state"], stale["reason"]) == ("ERROR", "SOURCE_BACKFILL_REQUIRED")
    assert release(client, stale["id"]).status_code == 409


def test_v8_needs_a_confirmed_number_of_assets_without_a_source_profile(system, enterprise_client):
    client, code = enterprise_client, "SOURCE_UNINDEXED_CONFIRMATION_REQUIRED"
    program = add(system, "Program", ORIGINAL)
    other = add(system, "Contract", b"Synthetic contract words")
    retired = add(system, "Old contract", b"Synthetic old contract words")
    assert client.post(f"/api/v1/assets/{retired.asset_id}/retire").is_success

    def options():
        return client.get("/api/v1/policies/options").json()

    def select(rule_set="rs-policy-v8", **extra):
        active = client.get("/api/v1/policies/active").json()
        return client.post("/api/v1/policies", json={"expected_version": active["id"], "rule_set": rule_set, **extra})

    assert options() == {"rule_sets": [f"rs-policy-v{n}" for n in range(1, 9)], "unindexed_assets": 2}
    for extra in ({}, {"confirm_unindexed_assets": 0}, {"confirm_unindexed_assets": 1}, {"confirm_unindexed_assets": 3}):
        response = select(**extra)
        assert response.status_code == 409 and response.json()["error"]["code"] == code
    for value in (-1, True, "2"):
        assert select(confirm_unindexed_assets=value).status_code == 422
    assert select("rs-policy-v7", confirm_unindexed_assets=2).status_code == 422
    assert client.get("/api/v1/policies/active").json()["rule_set"] == "rs-policy-v1"
    accepted = select(confirm_unindexed_assets=2)
    assert accepted.status_code == 201 and accepted.json()["unindexed_assets"] == 2
    assert "unindexed_assets" not in client.get("/api/v1/policies/active").json()

    # The confirmed gap is real: a renamed copy of an asset that has no source profile passes.
    assert submit(client, RENAMED, filename="a.py").json()["state"] == "ALLOWED"
    assert index(client, program, ORIGINAL).json()["added"]
    assert submit(client, RENAMED, filename="a.py").json()["reason"] == "SOURCE_FINGERPRINT_MATCH"

    # Another version of the same rule set needs a new confirmation, also when the rule set is left out.
    assert select(confirm_unindexed_assets=2).json()["error"]["code"] == code
    assert select(None).json()["error"]["code"] == code
    assert select(None, confirm_unindexed_assets=1).json()["unindexed_assets"] == 1
    assert client.post(f"/api/v1/assets/{other.asset_id}/retire").is_success
    assert options()["unindexed_assets"] == 0
    assert select().json()["unindexed_assets"] == 0
    assert "unindexed_assets" not in select("rs-policy-v7").json()


def test_the_rule_sets_on_offer_depend_on_the_server_setting(client, login):
    login(client)
    assert client.get("/api/v1/policies/options").json() == {"rule_sets": [f"rs-policy-v{n}" for n in range(1, 7)], "unindexed_assets": None}
