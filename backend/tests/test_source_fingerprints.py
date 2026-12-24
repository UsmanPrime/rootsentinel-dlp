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
