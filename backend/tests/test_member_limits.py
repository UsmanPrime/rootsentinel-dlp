"""One member cannot use up what the others need: transfer places, upload places, the tenant lock or connections."""
import asyncio
from collections import Counter
from datetime import timedelta
from uuid import uuid4

import pytest

from app.db import now
from app.enterprise_jobs import JobService
from app.enterprise_limits import SharedRateLimiter
from app.errors import DomainError
from app.tenant_api import PREFIX, SESSION
from app.tenant_release import TenantRelease

from .test_connector_delivery import connector_delivery  # noqa: F401
from .test_enterprise_identity import idp  # noqa: F401
from .test_release_race import unlimited
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import CONTENT, PROTECTED, delivery  # noqa: F401
from .test_transfer_slots import expire, send


@pytest.fixture
def locks(monkeypatch):
    taken, lock = [], JobService._tenant_lock
    monkeypatch.setattr(JobService, "_tenant_lock", lambda self, s, tenant: (taken.append(tenant), lock(self, s, tenant))[1])
    return taken


def refusal(answer):
    return answer.status_code, answer.json()["error"]["code"]


# ---------------------------------------------------------------- transfer places

def test_a_member_has_at_most_ten_open_transfers(delivery, system, tenants):
    owner, reviewer, _, scan, witness, _ = delivery
    unlimited(witness.service)
    paths = [scan() for _ in range(10)]
    assert refusal(send(owner)) == (429, "TRANSFER_MEMBER_LIMIT")
    assert send(reviewer).status_code == 202  # the others still have their places
    assert owner.post(paths[0] + "/release").status_code == 200
    assert send(owner).status_code == 202  # a released transfer gives its place back
    assert send(owner).status_code == 429
    expire(system[1], tenants[0], 11)
    assert send(owner).status_code == 202


def test_a_blocked_or_repeated_submission_is_counted_once(delivery):
    owner, _, _, _, witness, _ = delivery
    unlimited(witness.service)
    key = str(uuid4())
    for _ in range(12):
        assert send(owner, key).status_code == 202


# ---------------------------------------------------------------- upload places

def call(app, client, path, delay, chunks):
    """Drives the application directly, because the test client reads a whole body before it sends it."""
    waiting = [dict(type="http.request", body=part, more_body=number + 1 < len(chunks)) for number, part in enumerate(chunks)]
    sent, host = [], client.base_url.host
    headers = {"host": host, "origin": client.headers["Origin"], "x-csrf-token": client.headers["X-CSRF-Token"],
               "cookie": f"{SESSION}={client.cookies[SESSION]}", "content-type": "application/octet-stream", "idempotency-key": str(uuid4())}
    scope = dict(type="http", asgi={"version": "3.0"}, http_version="1.1", method="POST", scheme="https", path=PREFIX + path,
                 raw_path=(PREFIX + path).encode(), query_string=b"label=Synthetic+upload", root_path="",
                 headers=[(name.encode(), value.encode()) for name, value in headers.items()], client=("203.0.113.9", 1), server=(host, 443))

    async def receive():
        if len(waiting) < len(chunks):
            await asyncio.sleep(delay)
        return waiting.pop(0) if waiting else await asyncio.sleep(3600)

    async def send_(message):
        sent.append(message)

    async def run():
        await app(scope, receive, send_)
        return next(m["status"] for m in sent if m["type"] == "http.response.start"), b"".join(m.get("body", b"") for m in sent)

    return run()


@pytest.mark.parametrize("path", ["/jobs", "/transfers", "/assets"])
def test_a_member_uploads_one_file_at_a_time(delivery, path):
    owner, reviewer = delivery[:2]

    async def crowd():
        slow = asyncio.create_task(call(owner.app, owner, "/jobs", 3, [b"x", b"y"]))
        await asyncio.sleep(1)
        second = await call(owner.app, owner, path, 0, [CONTENT])
        other = await call(owner.app, reviewer, path, 0, [CONTENT])
        first = await slow
        return second, other[0], first[0], (await call(owner.app, owner, path, 0, [CONTENT]))[0]

    second, other, first, after = asyncio.run(crowd())
    assert second[0] == 429 and b"UPLOAD_IN_PROGRESS" in second[1]
    assert other in (201, 202) and first == 202 and after in (201, 202)


def test_a_failed_upload_gives_the_place_back(delivery):
    owner = delivery[0]

    async def crowd():
        return [(await call(owner.app, owner, "/jobs", 0, chunks))[0] for chunks in ([b"x" * (2 * 1024 * 1024 + 1)], [CONTENT])]

    assert asyncio.run(crowd()) == [413, 202]


# ---------------------------------------------------------------- the tenant lock

@pytest.fixture
def member(tenants, delivery):
    """Signs in another member of the tenant with the same release service."""
    service = delivery[4].service

    def enter(role):
        owner = delivery[0]
        if role != "ANALYST":
            assert owner.patch(f"{PREFIX}/members/{tenants[2]}", json={"role": role, "enabled": True}).status_code == 200
        return tenants[5](tenants[0], "analyst", lambda flow: TenantRelease(flow, service.signing, service.witness))

    return enter


def test_delegation_checks_the_transfer_before_the_lock_and_is_limited(connector_delivery, locks):
    owner, _, submit, _, _ = connector_delivery
    delegated, _, _, job, connector = submit()
    assert delegated.status_code == 201
    body = {"connector_id": connector, "destination": "fixture", "operation": "OBJECT_PUBLISH"}
    locks.clear()
    for _ in range(12):
        assert owner.post(f"{PREFIX}/transfers/{uuid4()}/delegate", json=body).status_code == 404
    assert owner.post(f"{PREFIX}/transfers/{job}/delegate", json=body).status_code == 409  # already delegated
    assert locks == []
    _, _, _, fresh, _ = submit(destination="elsewhere")
    codes = [owner.post(f"{PREFIX}/transfers/{fresh}/delegate", json=body | {"destination": "elsewhere"}).status_code for _ in range(12)]
    assert set(codes) == {403, 429} and codes[-1] == 429


def test_an_incident_change_checks_the_revision_before_the_lock_and_is_limited(delivery, member, locks):
    job = delivery[3](PROTECTED).rsplit("/", 1)[-1]
    analyst = member("ANALYST")
    path = f"{PREFIX}/incidents/{job}"
    locks.clear()
    for _ in range(12):
        assert refusal(analyst.patch(path, json={"expected_revision": 99, "state": "RESOLVED"})) == (409, "INCIDENT_REVISION_CONFLICT")
    assert locks == []
    revision, codes = 1, []
    for number in range(12):
        answer = analyst.patch(path, json={"expected_revision": revision, "state": "INVESTIGATING" if number % 2 == 0 else "OPEN"})
        codes.append(answer.status_code)
        revision = answer.json().get("revision", revision)
    assert codes[0] == 200 and codes[-1] == 429 and len(locks) == codes.count(200) + codes.count(409)


def test_a_finished_job_is_cancelled_without_the_lock(delivery, member, locks):
    operator = member("OPERATOR")
    job = upload(operator, "/jobs", CONTENT, str(uuid4())).json()["id"]
    assert operator.post(f"{PREFIX}/jobs/{job}/cancel").json()["state"] == "CANCELLED"
    locks.clear()
    for _ in range(20):
        assert operator.post(f"{PREFIX}/jobs/{job}/cancel").json()["state"] == "CANCELLED"
    assert locks == []


def test_saved_filters_are_limited(member, locks):
    analyst = member("ANALYST")
    codes = [analyst.post(f"{PREFIX}/incident-filters", json={"name": "Mine", "mine": bool(number % 2)}).status_code for number in range(12)]
    assert codes[0] == 200 and codes[-1] == 429


def test_a_release_that_fails_before_it_starts_cannot_be_repeated_without_a_limit(delivery, monkeypatch, locks):
    """With a broken signer the transfer is not used up, so only the limit stops its owner from taking the lock again."""
    owner, _, _, scan, witness, _ = delivery
    path = scan()

    def broken(*_):
        raise DomainError("TRANSPARENCY_SIGNING_FAILED", 503)

    with monkeypatch.context() as patch:
        patch.setattr(TenantRelease, "_head", broken)
        codes = [owner.post(path + "/release").status_code for _ in range(12)]
    assert codes[0] == 503 and codes[-1] == 429
    unlimited(witness.service)
    assert owner.post(path + "/release").status_code == 200  # a refusal for the limit spends nothing


def test_a_connector_asks_for_the_outcome_only_so_often(connector_delivery, locks):
    owner, _, submit, _, _ = connector_delivery
    _, path, headers, _, _ = submit()
    assert owner.post(path, headers=headers).status_code == 200
    codes = [owner.get(path, headers=headers).status_code for _ in range(12)]
    assert codes[0] == 200 and codes[-1] == 429


# ---------------------------------------------------------------- connections

BAD = {"missing": None, "empty": "", "short": "x" * 42, "long": "x" * 44, "other characters": "!" * 43, "very long": "x" * 5000}


@pytest.mark.parametrize("cookie", BAD.values(), ids=BAD)
def test_a_missing_or_malformed_cookie_opens_no_transaction(connector_delivery, tenants, monkeypatch, cookie):
    owner, jobs = connector_delivery[0], tenants[4]
    opened, begin, charge, charged = [], jobs.database.transaction, SharedRateLimiter.admit_peer, []
    monkeypatch.setattr(jobs.database, "transaction", lambda *args, **kwargs: (opened.append(1), begin(*args, **kwargs))[1])
    monkeypatch.setattr(SharedRateLimiter, "admit_peer", lambda self, *peer: (charged.append(1), charge(self, *peer))[1])
    owner.cookies.clear()
    if cookie is not None:
        owner.headers["Cookie"] = f"{SESSION}={cookie}"
    job, answers = uuid4(), Counter()
    reads = [route.path for route in owner.app.routes if "GET" in (getattr(route, "methods", None) or ()) and route.path.startswith(PREFIX)
             and "callback" not in route.path and "{identifier}" not in route.path]
    assert len(reads) > 15
    for path in reads:
        answers[owner.get(path.replace("{job}", str(job))).status_code] += 1
    assert answers == {401: len(reads)} and opened == []
    # A change is refused just as early. Only the count of strangers costs one short transaction.
    assert owner.post(PREFIX + "/logout").status_code == 401
    assert len(charged) == 1 and len(opened) == 1


def test_a_well_formed_cookie_is_still_looked_up(delivery):
    owner = delivery[0]
    owner.cookies.clear()
    owner.headers["Cookie"] = f"{SESSION}={'x' * 43}"
    assert refusal(owner.get(PREFIX + "/assets")) == (401, "AUTHENTICATION_REQUIRED")
