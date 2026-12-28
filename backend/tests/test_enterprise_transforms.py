from base64 import b32encode
from dataclasses import replace

from fastapi.testclient import TestClient
import pytest

from app.api import create_app
from app.content_views import Inspection
from app.crypto import fingerprint_bytes
from app.enterprise_inspect import LIMITS, _extract
from app.errors import Indeterminate

from .rescan_support import add_canary
from .test_gateway import release, submit
from .test_profiles import add
from .test_visitor import start  # noqa: F401


SOURCE = ("Private synthetic calibration note, with a café label.\n" * 4).encode()


def wrapped(data, width=19, newline=b"\n"):
    return newline.join(data[index:index + width] for index in range(0, len(data), width)) + newline


@pytest.fixture
def enterprise_client(system, login):
    settings = replace(system[0], enterprise_detection_enabled=True)
    app = create_app(settings)
    with TestClient(app, base_url=settings.origin, raise_server_exceptions=False) as client:
        client.headers["origin"] = settings.origin
        login(client)
        yield client


def policy(client, name="rs-policy-v7"):
    active = client.get("/api/v1/policies/active").json()
    return client.post("/api/v1/policies", json={"expected_version": active["id"], "rule_set": name})


def inspect_views(data, limits=LIMITS):
    inspection = Inspection(data, limits)
    _extract(inspection, lambda: None)
    return inspection.views


@pytest.mark.parametrize("encoded,step", [
    (wrapped(SOURCE.hex().encode()), "rs-wrapped-hex-v1"),
    (wrapped(SOURCE.hex().upper().encode(), newline=b"\r\n"), "rs-wrapped-hex-v1"),
    (wrapped(b32encode(SOURCE)), "rs-wrapped-base32-v1"),
    (SOURCE.decode().encode("utf-16-le"), "rs-utf16-bomless-le-v1"),
    (SOURCE.decode().encode("utf-16-be"), "rs-utf16-bomless-be-v1"),
    (SOURCE.replace(b"\n", b"\r\n"), "rs-crlf-to-lf-v1"),
    (SOURCE.replace("é".encode(), "e\u0301".encode()), "rs-nfc-v1"),
])
def test_transforms_restore_content_and_keep_deterministic_occurrences(encoded, step):
    first = inspect_views(encoded)
    view = next(item for item in first if item.provenance.transform_id == step)
    assert view.data == SOURCE and view.provenance.parent_id == first[0].provenance.id
    assert [v.provenance for v in first] == [v.provenance for v in inspect_views(encoded)]


@pytest.mark.parametrize("encoded,reason", [
    (b"0123456789abcdef0123\n0123456789abcdef012", "INSPECTION_MALFORMED"),
    (b"234567ABCDEF2345\n234567ABCDEF2345\n", "INSPECTION_INCOMPLETE"),
    (b"MZXW6YTBOIMZXW6Y\nAAAAAAAAAAAAAA=Q\n", "INSPECTION_MALFORMED"),
    (SOURCE.decode().encode("utf-16-le") + b"\x00", "INSPECTION_MALFORMED"),
])
def test_recognized_malformed_or_ambiguous_refuses(encoded, reason):
    with pytest.raises(Indeterminate, match=reason):
        inspect_views(encoded)


def test_aggregate_depth_and_decoded_byte_budget():
    inner = wrapped(SOURCE.hex().encode())
    encoded = wrapped(b32encode(inner))
    views = inspect_views(encoded)
    assert [view.provenance.depth for view in views] == [0, 1, 2]
    assert views[-1].data == SOURCE
    with pytest.raises(Indeterminate, match="INSPECTION_EXHAUSTED"):
        inspect_views(encoded, replace(LIMITS, depth=1))
    with pytest.raises(Indeterminate, match="INSPECTION_EXHAUSTED"):
        inspect_views(encoded, replace(LIMITS, derived_bytes=len(inner) + len(SOURCE) - 1))


def test_opt_in_requires_configuration(client, login):
    login(client)
    response = policy(client)
    assert response.status_code == 409
    assert client.get("/api/v1/policies/active").json()["rule_set"] == "rs-policy-v1"


def test_real_gateway_blocks_derived_copy_and_releases_original_bytes_once(system, enterprise_client):
    add(system, "Protected calibration", SOURCE)
    assert policy(enterprise_client).status_code == 201
    encoded = wrapped(SOURCE.hex().encode())
    result = submit(enterprise_client, encoded).json()
    assert (result["state"], result["reason"]) == ("BLOCKED", "INSPECTION_EXACT_PROTECTED_FILE")
    detection = result["scan"]["detection"]
    assert detection["manifest"] == fingerprint_bytes(encoded).manifest.to_dict()
    evidence = next(profile for profile in detection["profiles"] if profile.get("view"))
    assert evidence["view"]["transform_id"] == "rs-wrapped-hex-v1"
    assert evidence["matches"][0]["intervals"] == [[0, len(SOURCE)]]
    assert release(enterprise_client, result["id"]).status_code == 409

    malformed = submit(enterprise_client, b"0123456789abcdef0123\n0123456789abcdef012").json()
    assert not malformed["release_eligible"] and malformed["state"] == "ERROR"
    assert release(enterprise_client, malformed["id"]).status_code == 409

    clean = b"A public synthetic bulletin.\r\n"
    allowed = submit(enterprise_client, clean).json()
    assert allowed["release_eligible"]
    assert release(enterprise_client, allowed["id"]).content == clean
    assert release(enterprise_client, allowed["id"]).status_code == 409
    assert enterprise_client.post("/api/v1/audit/verify").json()["valid"]


def test_repaired_canary_hashes_complete_token_and_records_view_offsets(system, enterprise_client):
    from app.canaries import SYNTHETIC_TOKEN

    add_canary(system, SYNTHETIC_TOKEN, synthetic=False)
    assert policy(enterprise_client).status_code == 201
    token = SYNTHETIC_TOKEN.encode()
    raw = b"Calibration marker " + token[:14] + b" " + token[14:] + b".\n"
    data = wrapped(raw.hex().encode())
    item = submit(enterprise_client, data).json()
    assert (item["state"], item["reason"]) == ("BLOCKED", "CANARY_TOKEN_MATCHED")
    evidence = next(p for p in item["scan"]["detection"]["profiles"] if p["profile_id"] == "rs-canary-separator-v1")
    assert evidence["matches"][0]["intervals"] == [[19, 19 + len(token) + 1]]
    assert token.decode() not in str(evidence)


def test_visitor_scope_applies_to_new_views(system, start, credentials):
    from app.bootstrap import seed_synthetic_canary
    from app.canaries import SYNTHETIC_TOKEN

    env = start(enterprise_detection_enabled=True)
    seed_synthetic_canary(env.db, env.audit)
    private = b"RSC1-" + b32encode(b"SyntheticPrivate").rstrip(b"=")
    add_canary(system, private, synthetic=False)
    admin = env.signed_in("admin", credentials[0])
    assert policy(admin).status_code == 201
    visitor = env.visitor()

    def encoded(token):
        raw = b"Synthetic inspection reference " + token + b".\n"
        return wrapped(raw.hex().encode())

    assert submit(admin, encoded(private)).json()["state"] == "BLOCKED"
    unseen = submit(visitor, encoded(private)).json()
    assert unseen["state"] == "ALLOWED" and unseen["scan"]["decision"]["reason"] != "CANARY_TOKEN_MATCHED"
    visible = submit(visitor, encoded(SYNTHETIC_TOKEN.encode())).json()
    assert (visible["state"], visible["reason"]) == ("BLOCKED", "CANARY_TOKEN_MATCHED")
