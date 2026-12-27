"""Opt-in: wake delivery on a real TLS Redis primary with a replica, in disposable containers bound to 127.0.0.1.

Set ROOTSENTINEL_LIVE_REDIS=1 and use a machine with Docker. The image is the one pinned in docker/enterprise-redis.Dockerfile.
"""
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
from threading import Timer
from time import monotonic, sleep
from uuid import uuid4

import pytest

from app.enterprise_jobs import JobService, ScanJob, ScanResult
from app.errors import DomainError
from app.job_wake_spool import execute_wake
from app.stream_wake import GROUP, StreamWake

from .test_enterprise_jobs import services  # noqa: F401

ROOT = Path(__file__).parents[2] / "docker"
pytestmark = pytest.mark.skipif(os.environ.get("ROOTSENTINEL_LIVE_REDIS") != "1", reason="Opt-in live Redis qualification")


def docker(*args, check=True):
    done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60, check=False)
    assert not check or done.returncode == 0, done.stderr
    return done.stdout.strip()


def certificates(folder):
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    from cryptography.x509.oid import NameOID

    key, now = ec.generate_private_key(ec.SECP256R1()), datetime.now(UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Synthetic Redis test")])
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
                   .not_valid_after(now + timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                   .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
                   .sign(key, SHA256()))
    for file in ("cert.pem", "ca.pem"):
        (folder / file).write_bytes(certificate.public_bytes(Encoding.PEM))
    (folder / "key.pem").write_bytes(key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))


class Cluster:
    """Containers of one test, on a network of their own."""

    def __init__(self, folder, tenant):
        self.name, self.folder, self.tenant = "rs-live-redis-" + uuid4().hex[:8], folder, tenant
        self.secrets = {user: secrets.token_urlsafe(24) for user in ("worker", "replica", "operator")}
        self.image = re.search(r"^FROM (redis@sha256:[0-9a-f]{64})$", (ROOT / "enterprise-redis.Dockerfile").read_text(), re.M)[1]
        certificates(folder)
        stated = re.findall(r"^# +(user <name>.*|  -@all.*)$", (ROOT / "enterprise-redis.conf").read_text(), re.M)
        rule = " ".join(part.strip() for part in stated).replace("<name>", "worker").replace("<tenant>", tenant).replace(
            "<sha256 of the password>", self.digest("worker"))  # the documented rule itself is under test
        (folder / "users.acl").write_text(f"user default off\n{rule}\nuser replica on #{self.digest('replica')} -@all +psync +replconf +ping\n"
                                          f"user operator on #{self.digest('operator')} ~* &* +@all\n", newline="\n")
        (folder / "replication.conf").write_text(f"masteruser replica\nmasterauth {self.secrets['replica']}\n", newline="\n")
        for file in folder.iterdir():
            file.chmod(0o644)  # throwaway material that the container user has to read
        docker("network", "create", self.name)
        self.nodes = {}

    def digest(self, user):
        return sha256(self.secrets[user].encode()).hexdigest()

    def start(self, node, primary=None):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]  # fixed, so that it survives a restart
        extra = ("--replicaof", f"{self.name}-{primary}", "6379") if primary else ()
        docker("run", "--detach", "--name", f"{self.name}-{node}", "--network", self.name, "--publish", f"127.0.0.1:{port}:6379",
               "--memory", "128m", "--volume", f"{self.folder}:/etc/rootsentinel:ro",
               "--volume", f"{ROOT / 'enterprise-redis.conf'}:/usr/local/etc/redis.conf:ro", self.image,
               "redis-server", "/usr/local/etc/redis.conf", *extra)
        self.nodes[node] = port
        self.wait(node, "PONG", "ping")
        if primary:
            self.wait(node, "master_link_status:up", "info", "replication")

    def operator(self, node, *command, check=True):
        return docker("exec", "--env", "REDISCLI_AUTH=" + self.secrets["operator"], f"{self.name}-{node}", "redis-cli", "--tls", "--cacert",
                      "/etc/rootsentinel/ca.pem", "--user", "operator", "--no-auth-warning", *command, check=check)

    def wait(self, node, expected, *command):
        limit = monotonic() + 20
        while expected not in self.operator(node, *command, check=False):
            assert monotonic() < limit, docker("logs", "--tail", "20", f"{self.name}-{node}", check=False)
            sleep(0.1)

    def connect(self, node, consumer="worker", **changes):
        config = {"host": "127.0.0.1", "port": self.nodes[node], "username": "worker", "credential_file": "worker",
                  "ca_file": str(self.folder / "ca.pem"), "consumer": consumer, "aof_replicas": 1}
        return StreamWake.connect(config | changes, self.tenant, lambda name: self.secrets.get(name, name))

    def close(self):
        for node in self.nodes:
            docker("rm", "--force", "--volumes", f"{self.name}-{node}", check=False)
        docker("network", "rm", self.name, check=False)


@pytest.fixture
def live(services, tmp_path):  # noqa: F811
    original, _, _, (tenant, _), (user, _) = services
    cluster = Cluster(tmp_path, tenant)
    try:
        cluster.start("first")
        cluster.start("second", "first")
        stream = cluster.connect("first")
        stream.initialize()
        jobs = JobService(original.database, original.snapshots, stream, sqlite_test_clock=original.clock)
        yield jobs, cluster, stream, tenant, user
        stream.close()
    finally:
        cluster.close()


SCANS = []


def allow(lease, _data):
    SCANS.append(lease.wake.job_id)
    return ScanResult("ALLOW")


def count(jobs, tenant):
    with jobs.database.transaction() as session:
        jobs._scope(session, tenant)
        return session.query(ScanJob).filter_by(tenant_id=tenant).count()


def test_wake_duplicate_corrupt_message_and_restart(live):
    jobs, cluster, stream, tenant, user = live
    with socket.create_connection(("127.0.0.1", cluster.nodes["first"]), 3) as plain:  # no answer without TLS
        plain.sendall(b"PING\r\n")
        plain.settimeout(3)
        try:
            assert b"PONG" not in plain.recv(64)
        except OSError:
            pass

    # A waiting worker is woken by the message, not by a timer.
    waiting, admitted = cluster.connect("first", "waiting"), []
    timer = Timer(0.7, lambda: admitted.append(jobs.admit(tenant, user, uuid4(), b"Wakes the worker").wake))
    timer.start()
    started = monotonic()
    waiting.drain(jobs, allow)
    assert monotonic() - started < 1.9  # the blocking read alone lasts two seconds
    timer.join()
    assert jobs.status(admitted[0], user).decision == "ALLOW"

    # The confirmation of both copies is quick, because an admission holds the tenant row while it waits.
    started = monotonic()
    for _ in range(10):
        stream.publish(admitted[0])
    assert monotonic() - started < 2, "one of them alone can take a second when the replica is asked only once"
    stream.drain(jobs, allow)

    # A duplicate is acknowledged and does not scan again.
    stream.publish(admitted[0])
    stream.publish(admitted[0])
    stream.drain(jobs, allow)
    assert SCANS.count(admitted[0].job_id) == 1 and stream.client.xlen(stream.stream) == 0

    # A corrupt message goes to quarantine, and the job behind it still runs.
    cluster.operator("first", "xadd", stream.stream, "*", "version", "1", "job", "synthetic damage")
    healthy = jobs.admit(tenant, user, uuid4(), b"Behind the damage").wake
    stream.run(jobs, allow, once=True, sleep=pytest.fail)
    assert jobs.status(healthy, user).decision == "ALLOW" and stream.client.xlen(stream.stream) == 0
    kept = cluster.operator("first", "xrange", stream.stream + ":quarantine", "-", "+")
    assert "WAKE_CORRUPT" in kept and "synthetic damage" not in kept

    # A confirmed wake survives a killed primary.
    wake = jobs.admit(tenant, user, uuid4(), b"Survives the restart").wake
    docker("kill", f"{cluster.name}-first")
    docker("start", f"{cluster.name}-first")
    cluster.wait("first", "PONG", "ping")
    stream.run(jobs, allow, once=True)
    assert jobs.status(wake, user).decision == "ALLOW" and SCANS.count(wake.job_id) == 1

    # The account cannot reach another tenant or an administrative command.
    from redis.exceptions import NoPermissionError
    for command in (("XLEN", f"rootsentinel:wake:{uuid4()}"), ("CONFIG", "GET", "*"), ("FLUSHALL",), ("KEYS", "*"), ("ACL", "LIST")):
        with pytest.raises(NoPermissionError):
            stream.client.execute_command(*command)


def test_short_outage_and_wrong_trust(live, tmp_path_factory):
    jobs, cluster, stream, tenant, user = live
    wake, before = jobs.admit(tenant, user, uuid4(), b"Before the outage").wake, count(jobs, tenant)
    docker("kill", f"{cluster.name}-first")
    with pytest.raises(DomainError, match="JOB_ADMISSION_UNAVAILABLE"):  # nothing is accepted without a stored wake
        jobs.admit(tenant, user, uuid4(), b"During the outage")
    assert count(jobs, tenant) == before
    waits = []
    with pytest.raises(DomainError, match="DURABLE_WAKE_UNAVAILABLE"):  # a long outage ends the worker with a safe code
        stream.run(jobs, allow, once=True, sleep=waits.append)
    assert len(waits) == 6
    timer = Timer(2, docker, ("start", f"{cluster.name}-first"))
    timer.start()
    stream.run(jobs, allow, once=True)  # a short one is waited out
    timer.join()
    assert jobs.status(wake, user).decision == "ALLOW" and SCANS.count(wake.job_id) == 1

    # A connection that breaks during the blocking read is made again.
    timer = Timer(0.5, docker, ("restart", "--time", "0", f"{cluster.name}-first"))
    timer.start()
    stream.run(jobs, allow, once=True)
    timer.join()
    cluster.wait("first", "PONG", "ping")
    cluster.wait("first", "state=online", "info", "replication")
    assert jobs.admit(tenant, user, uuid4(), b"After the outage")

    foreign = tmp_path_factory.mktemp("foreign")
    certificates(foreign)
    from redis.exceptions import AuthenticationError, ConnectionError as RedisConnectionError
    with pytest.raises(RedisConnectionError, match="CERTIFICATE_VERIFY_FAILED"):
        cluster.connect("first", ca_file=str(foreign / "ca.pem")).client.xlen(stream.stream)
    with pytest.raises(RedisConnectionError, match="(?i)hostname|certificate"):
        cluster.connect("first", host="localhost").client.xlen(stream.stream)
    with pytest.raises(AuthenticationError):
        cluster.connect("first", credential_file="wrong").client.xlen(stream.stream)


def test_failover_to_the_replica(live):
    jobs, cluster, stream, tenant, user = live
    waiting = jobs.admit(tenant, user, uuid4(), b"Not yet delivered").wake
    started = jobs.admit(tenant, user, uuid4(), b"Delivered to a lost worker").wake
    done = jobs.admit(tenant, user, uuid4(), b"Finished before the failover").wake
    delivered = stream.client.xreadgroup(GROUP, "lost", {stream.stream: ">"}, count=3)[0][1]
    assert execute_wake(jobs, done, scoped_scan=allow).acknowledge  # finished, and its acknowledgement was lost
    docker("kill", f"{cluster.name}-first")

    second = cluster.connect("second", "survivor")
    with pytest.raises(DomainError, match="DURABLE_WAKE_UNAVAILABLE"):  # a replica that was not promoted accepts nothing
        second.publish(waiting)
    cluster.operator("second", "replicaof", "no", "one")
    moved = JobService(jobs.database, jobs.snapshots, second, sqlite_test_clock=jobs.clock)
    before = count(moved, tenant)
    with pytest.raises(DomainError, match="JOB_ADMISSION_UNAVAILABLE"):  # one copy is not enough for a new job
        moved.admit(tenant, user, uuid4(), b"Only one copy")
    assert count(moved, tenant) == before
    cluster.start("third", "second")

    for message, _ in delivered:  # as if the time of the lost worker had passed
        cluster.operator("second", "xclaim", second.stream, GROUP, "lost", "0", message, "IDLE", "600000")
    second.run(moved, allow, once=True, sleep=pytest.fail)
    assert [moved.status(wake, user).decision for wake in (waiting, started, done)] == ["ALLOW"] * 3
    assert all(SCANS.count(wake.job_id) == 1 for wake in (waiting, started, done))
    after = moved.admit(tenant, user, uuid4(), b"After the failover").wake
    second.run(moved, allow, once=True, sleep=pytest.fail)
    assert moved.status(after, user).decision == "ALLOW" and second.client.xlen(second.stream) == 0
    second.close()
