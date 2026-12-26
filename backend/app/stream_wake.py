"""Cross-host wake delivery using a dedicated Redis stream and one consumer group."""

from hashlib import sha256
import re
import ssl
import time
from uuid import UUID

from .enterprise_jobs import LEASE_SECONDS, Wake
from .errors import DomainError
from .job_wake_spool import execute_wake, report_wake
from .provider_calls import bounded


GROUP = "rootsentinel-v1"
MAX_WAKES = 4096
BATCH = 16
RETRIES = 6
QUARANTINE_LIMIT = 256
# A replica answers the first request before it has flushed and speaks up again only after a second. Asking again gets the
# answer within milliseconds. Together the requests wait at most 3 s.
CONFIRM_MILLISECONDS = (20, 80, 2900)
PUBLISH_WAKE_SECONDS = 4.0  # above the 3 s that WAITAOF may wait for the replicas
_ENQUEUE = """
if redis.call('XLEN', KEYS[1]) >= tonumber(ARGV[1]) then
    return redis.error_reply('WAKE_CAPACITY')
end
return redis.call('XADD', KEYS[1], '*', 'version', '1', 'job', ARGV[2])
"""


def _connection_fault(error):
    """Faults that a short wait can cure. Rejected credentials and unexpected replies are not among them."""
    try:
        from redis import exceptions
    except ImportError:
        return isinstance(error, (ConnectionError, TimeoutError))
    if isinstance(error, (exceptions.AuthenticationError, exceptions.AuthorizationError)):
        return False
    return isinstance(error, (ConnectionError, TimeoutError, exceptions.ConnectionError, exceptions.TimeoutError,
                              exceptions.ReadOnlyError))


def _job(fields):
    """The job identity of a well-formed message, otherwise None."""
    try:
        if set(fields) == {"version", "job"} and fields["version"] == "1" and str(UUID(fields["job"])) == fields["job"]:
            return fields["job"]
    except (TypeError, ValueError, AttributeError):
        pass
    return None


class StreamWake:
    def __init__(self, client, tenant, consumer, replicas):
        if (str(UUID(tenant)) != tenant or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", consumer)
                or type(replicas) is not int or not 1 <= replicas <= 3):
            raise ValueError("Invalid distributed wake configuration")
        self.client, self.tenant, self.consumer, self.replicas = client, tenant, consumer, replicas
        self.stream = f"rootsentinel:wake:{tenant}"
        self.cursor = "0-0"

    @classmethod
    def connect(cls, config, tenant, read_credential):
        from redis import Redis
        from redis.backoff import NoBackoff
        from redis.retry import Retry

        client = Redis(host=config["host"], port=int(config["port"]), username=config["username"],
                       password=read_credential(config["credential_file"]), ssl=True, ssl_ca_certs=config["ca_file"],
                       ssl_cert_reqs="required", ssl_check_hostname=True, ssl_min_version=ssl.TLSVersion.TLSv1_2,
                       socket_connect_timeout=3, socket_timeout=6, retry=Retry(NoBackoff(), 0),
                       decode_responses=True, encoding_errors="backslashreplace", max_connections=4)
        return cls(client, tenant, config["consumer"], config["aof_replicas"])

    def initialize(self):
        from redis.exceptions import ResponseError

        try:
            self.client.xgroup_create(self.stream, GROUP, id="0-0", mkstream=True)
        except ResponseError as error:
            if not str(error).startswith("BUSYGROUP"):
                raise

    def publish(self, wake):
        if wake.tenant_id != self.tenant or str(UUID(wake.job_id)) != wake.job_id:
            raise ValueError("Invalid wake identity")
        # The admission holds the tenant lock while it publishes.
        bounded(PUBLISH_WAKE_SECONDS, "DURABLE_WAKE_UNAVAILABLE", self._publish, wake)

    def _publish(self, wake):
        # All commands use one connection. A timeout may leave an orphan wake. The database lock resolves it.
        try:
            with self.client.pipeline(transaction=False) as pipe:
                pipe.eval(_ENQUEUE, 1, self.stream, MAX_WAKES, wake.job_id)
                for wait in CONFIRM_MILLISECONDS:
                    pipe.execute_command("WAITAOF", 1, self.replicas, wait)
                message, *confirmed = pipe.execute()
            local, replicas = confirmed[-1]
            if not re.fullmatch(r"[0-9]+-[0-9]+", message) or local != 1 or replicas < self.replicas:
                raise ValueError("Unconfirmed durable write")
        except Exception:
            raise DomainError("DURABLE_WAKE_UNAVAILABLE", 503) from None

    def run(self, jobs, scan, *, once=False, sleep=time.sleep):
        """Serve wakes, ride out short connection faults and stop with a safe code when an outage lasts.

        A lost reply is safe to repeat. An unacknowledged message is delivered again and a finished job is only acknowledged.
        """
        recovered, failures = once, 0
        while True:
            try:
                if not recovered:
                    jobs.recover_wakes(self.tenant)
                    recovered = True
                again = self.drain(jobs, scan)
            except Exception as error:
                if not (_connection_fault(error) or getattr(error, "code", None) == "DURABLE_WAKE_UNAVAILABLE"):
                    raise
                failures += 1
                if failures > RETRIES:
                    raise DomainError("DURABLE_WAKE_UNAVAILABLE", 503) from None
                report_wake("DURABLE_WAKE_UNAVAILABLE")
                sleep(min(8, 2 ** (failures - 2)))
                continue
            failures = 0
            if once and not again:
                return

    def _quarantine(self, jobs, corrupt):
        """Publish the outstanding jobs again before a message leaves the queue, so its job keeps a wake.
        Only a digest is kept. A refusal leaves the message pending and does not stop the worker."""
        try:
            jobs.recover_wakes(self.tenant)
            for message, fields in corrupt:
                record = {"code": "WAKE_CORRUPT", "message": message,
                          "sha256": sha256(repr(fields).encode("utf-8", "backslashreplace")).hexdigest()}
                with self.client.pipeline(transaction=True) as pipe:
                    pipe.xadd(self.stream + ":quarantine", record, maxlen=QUARANTINE_LIMIT)
                    pipe.xack(self.stream, GROUP, message)
                    pipe.xdel(self.stream, message)
                    pipe.execute()
                report_wake("WAKE_CORRUPT")
            return True
        except Exception as error:
            if _connection_fault(error):
                raise
            report_wake("WAKE_QUARANTINE_UNAVAILABLE")
            return False

    def drain(self, jobs, scan):
        """One batch. True means that jobs were published again and another batch is due."""
        cursor, messages, deleted = self.client.xautoclaim(self.stream, GROUP, self.consumer, (LEASE_SECONDS + 5) * 1000,
                                                        self.cursor, count=BATCH)
        self.cursor = cursor
        if deleted:
            raise DomainError("DURABLE_WAKE_HISTORY_LOST", 503)
        if not messages:
            deliveries = self.client.xreadgroup(GROUP, self.consumer, {self.stream: ">"}, count=BATCH, block=2000)
            messages = deliveries[0][1] if deliveries else []
        corrupt = []
        for message, fields in messages:
            job = _job(fields)
            if job is None:
                corrupt.append((message, fields))
                continue
            result = execute_wake(jobs, Wake(self.tenant, job), scoped_scan=scan)
            if result is None or not result.acknowledge:
                continue
            with self.client.pipeline(transaction=True) as pipe:
                pipe.xack(self.stream, GROUP, message)
                pipe.xdel(self.stream, message)
                pipe.execute()
        return bool(corrupt) and self._quarantine(jobs, corrupt)

    def close(self):
        self.client.close()
