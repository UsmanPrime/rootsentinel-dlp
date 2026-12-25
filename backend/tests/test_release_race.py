"""Repeated concurrent tenant releases on PostgreSQL with the witness gate on.

Every delivered byte is counted. A transfer is delivered at most once, a refused request carries no payload, and an
attempt is consumed without delivery only when a membership or policy change landed between its two locked checks.
Lock order on the tenant row is the serialization order, so it decides which side of a change a release was on.
"""
from concurrent.futures import ThreadPoolExecutor
from itertools import count
import json
import os
import random
from threading import Barrier, Lock, local
import time
from uuid import uuid4

import pytest
from sqlalchemy import func, select, update

from app.enterprise_limits import Limits
from app.tenant_api import PREFIX
from app.tenant_registry import TenantRegistry
from app.tenant_release import ReleaseAttempt, TenantRelease, TenantTransfer
from app.tenant_snapshots import TenantSnapshots

from .test_enterprise_identity import idp  # noqa: F401
from .test_tenant_api import tenants, upload  # noqa: F401
from .test_tenant_release import PROPOSALS, delivery, newest  # noqa: F401


# Every push runs 20 rounds. The manual enterprise workflow sets 100 for both.
ROUNDS = int(os.environ.get("ROOTSENTINEL_RACE_ROUNDS", "20"))
CHANGE_ROUNDS = int(os.environ.get("ROOTSENTINEL_RACE_CHANGE_ROUNDS", "20"))


def report(name, values):
    path = os.environ.get("ROOTSENTINEL_RACE_REPORT")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps({"test": name} | values, sort_keys=True) + "\n")


class Jitter:
    """Delay each witness exchange by a random amount so releases finish their gate out of order."""

    def __init__(self, witness, upper):
        self.witness, self.upper = witness, upper

    def latest(self, log_id):
        time.sleep(random.uniform(0, self.upper))
        return self.witness.latest(log_id)

    def accept(self, head, proof):
        time.sleep(random.uniform(0, self.upper))
        ack = self.witness.accept(head, proof)
        time.sleep(random.uniform(0, self.upper))
        return ack


def postgres_only(system):
    if system[1].engine.dialect.name != "postgresql":
        pytest.skip("Release race qualification needs PostgreSQL row locks")


def unlimited(service):
    service.flow.limiter.limits = Limits(10000, 10000, 10000, 10000, 10000)


def attempts(system):
    with system[1].transaction() as s:
        return s.scalar(select(func.count()).select_from(ReleaseAttempt))


@pytest.mark.parametrize("storage", ["local", "postgresql"])
def test_repeated_concurrent_releases_deliver_each_transfer_once(system, delivery, tenants, storage):
    postgres_only(system)
    random.seed(20261222)
    owner, _, _, scan, fault, jobs = delivery
    tenant, login = tenants[0], tenants[5]
    service = fault.service
    unlimited(service)
    if storage == "postgresql":
        jobs.snapshots, jobs.snapshot_backend = TenantSnapshots(jobs.database, tenant), "postgresql"
    fault.witness = Jitter(fault.witness, 0.08)
    covered = []

    def instance(flow):
        built = TenantRelease(flow, service.signing, service.witness)
        spy(built)
        return built

    def spy(target):
        covering = target._covering
        target._covering = lambda sequence, size: covered.append(sequence) or covering(sequence, size)

    spy(service)

    # A second application instance with its own delivery slots, holding the same signed-in session.
    replica = login(tenant, "admin", instance)
    replica.cookies.clear()
    replica.cookies.update(dict(owner.cookies))
    replica.headers["X-CSRF-Token"] = owner.headers["X-CSRF-Token"]

    statuses, violations, delivered_bytes, expected_bytes, retried = {}, [], 0, 0, 0
    with owner, replica, ThreadPoolExecutor(4) as pool:
        for number in range(ROUNDS):
            payloads = [f"Synthetic public delivery {storage} round {number} side {side}".encode() for side in "AB"]
            paths = [scan(payload) for payload in payloads]
            plan = [(owner, 0), (replica, 0), (owner, 1), (replica, 1)]
            random.shuffle(plan)
            barrier = Barrier(len(plan))

            def release(item):
                client, side = item
                barrier.wait(timeout=30)
                return side, client.post(paths[side] + "/release")

            results = list(pool.map(release, plan))
            sent = {0: 0, 1: 0}

            def take(side, response):
                nonlocal delivered_bytes
                code = response.status_code if response.status_code == 200 else (
                    f"{response.status_code} {response.json()['error']['code']}")
                statuses[str(code)] = statuses.get(str(code), 0) + 1
                if response.status_code == 200:
                    sent[side] += 1
                    delivered_bytes += len(response.content)
                    if response.content != payloads[side]:
                        violations.append((number, side, "wrong bytes"))
                else:
                    if any(payload in response.content for payload in payloads):
                        violations.append((number, side, "payload in refusal"))
                    if code not in ("409 TENANT_RELEASE_CONSUMED", "503 TENANT_RELEASE_CAPACITY"):
                        violations.append((number, side, str(code)))

            for side, response in results:
                take(side, response)
            for side in (0, 1):
                expected_bytes += len(payloads[side])
                if not sent[side]:
                    # Both requests for this side were turned away for capacity, so nothing may have been consumed.
                    retried += 1
                    take(side, owner.post(paths[side] + "/release"))
                if sent[side] != 1:
                    violations.append((number, side, f"delivered {sent[side]} times"))

        consumed = attempts(system)
        final = service.verify_rotation()

    report(f"releases[{storage}]", dict(rounds=ROUNDS, transfers=2 * ROUNDS, attempts=consumed, statuses=statuses,
                                        delivered_bytes=delivered_bytes, expected_bytes=expected_bytes,
                                        resolved_from_later_head=len(covered), retried_after_capacity=retried,
                                        final_state=final["state"], violations=len(violations)))
    assert violations == []
    assert consumed == 2 * ROUNDS
    assert ROUNDS < 100 or covered, "no release was ever acknowledged out of order"
    assert delivered_bytes == expected_bytes
    assert final["state"] == "MATCHED" and final["local_size"] == 2 * ROUNDS + 1


def test_releases_racing_membership_policy_and_registry_changes(system, delivery, tenants, monkeypatch):
    postgres_only(system)
    random.seed(20261223)
    owner, reviewer, _, scan, fault, jobs = delivery
    tenant, login = tenants[0], tenants[5]
    service = fault.service
    unlimited(service)
    fault.witness = Jitter(fault.witness, 0.04)

    clock, clock_lock, current, locks = count(), Lock(), local(), {}
    take_lock = jobs._tenant_lock

    def ordered_lock(session, identifier):
        held = take_lock(session, identifier)
        tag = getattr(current, "tag", None)
        if tag is not None:
            with clock_lock:
                locks.setdefault(tag, []).append(next(clock))
        return held

    jobs._tenant_lock = ordered_lock

    def tagged(owner_class, name, tag_name):
        original = getattr(owner_class, name)

        def call(*args, **kwargs):
            current.tag = (tag_name, round_number)
            try:
                return original(*args, **kwargs)
            finally:
                current.tag = None

        monkeypatch.setattr(owner_class, name, call)

    round_number = -1
    tagged(TenantRelease, "deliver", "release")
    tagged(TenantRelease, "decide", "change")
    tagged(TenantRegistry, "update_member", "change")
    tagged(TenantRegistry, "protect", "change")

    member = owner.get(PREFIX + "/session").json()["user_id"]
    outcomes, violations, revision = {}, [], 1

    def propose(author, allow):
        response = author.post(PROPOSALS, json={"allow": allow, "base_revision": revision, "seen_action": newest(author)})
        assert response.status_code == 201, response.text
        return PROPOSALS + "/" + response.json()["id"] + "/decision"

    with ThreadPoolExecutor(2) as pool:
        for number in range(CHANGE_ROUNDS):
            kind = ("policy", "membership", "registry")[number % 3]
            payload = f"Synthetic public delivery change round {number}".encode()
            path = scan(payload)
            if kind == "policy":
                decision = propose(owner, False)
                agreed = {"approved": True, "seen_action": newest(reviewer)}
                change = lambda: reviewer.post(decision, json=agreed)
            elif kind == "membership":
                change = lambda: reviewer.patch(PREFIX + "/members/" + member,
                                                json={"role": "TENANT_ADMIN", "enabled": False})
            else:
                label = f"/assets?label=Race{number}"
                body = f"Synthetic protected race content {number} {uuid4().hex}".encode()
                change = lambda: upload(reviewer, label, body)
            round_number = number
            before = attempts(system)
            barrier = Barrier(2)

            def run(action, delay):
                barrier.wait(timeout=30)
                time.sleep(delay)
                return action()

            early = random.random() < 0.5
            delay = random.uniform(0, 0.5)
            released = pool.submit(run, lambda: owner.post(path + "/release"), delay if early else 0)
            changed = pool.submit(run, change, 0 if early else delay)
            response, applied = released.result(), changed.result()
            round_number = -1
            consumed = attempts(system) - before
            assert applied.status_code in (200, 201), applied.text

            release_locks = locks.get(("release", number), [])
            change_lock = locks[("change", number)][-1]
            if len(release_locks) >= 2 and change_lock > release_locks[1]:
                position = "after final check"
            elif release_locks and change_lock > release_locks[0]:
                position = "between checks"
            else:
                position = "before release"
            if response.status_code == 200:
                if position != "after final check":
                    violations.append((number, kind, position, "delivered after the change"))
                if response.content != payload or consumed != 1:
                    violations.append((number, kind, position, "wrong bytes or attempt count"))
            else:
                if payload in response.content:
                    violations.append((number, kind, position, "payload in refusal"))
                if position == "after final check":
                    violations.append((number, kind, position, f"refused {response.status_code}"))
                if consumed != (1 if position == "between checks" else 0):
                    violations.append((number, kind, position, f"consumed {consumed}"))
            key = f"{kind}, {position}, {response.status_code}"
            outcomes[key] = outcomes.get(key, 0) + 1
            # A refused transfer keeps one of the tenant's 20 slots until it expires. Free it for the next round.
            with system[1].transaction() as s:
                s.execute(update(TenantTransfer).values(purged=True))

            if kind == "policy":
                revision += 1
                decision = propose(owner, True)
                assert reviewer.post(decision, json={"approved": True, "seen_action": newest(reviewer)}).status_code == 200
                revision += 1
            elif kind == "membership":
                restored = reviewer.patch(PREFIX + "/members/" + member, json={"role": "TENANT_ADMIN", "enabled": True})
                assert restored.status_code == 200, restored.text
                fresh = login(tenant, "admin", lambda flow: TenantRelease(flow, service.signing, service.witness))
                # The scan helper keeps the original client, so move the new session onto it.
                owner.cookies.clear()
                owner.cookies.update(dict(fresh.cookies))
                owner.headers["X-CSRF-Token"] = fresh.headers["X-CSRF-Token"]

    jobs._tenant_lock = take_lock
    report("changes", dict(rounds=CHANGE_ROUNDS, outcomes=outcomes, violations=violations))
    assert violations == []
