"""Atomic shared rate limits for trusted enterprise admission callers. No timers or idle queries."""

from dataclasses import dataclass
from hashlib import sha256
import hmac
from ipaddress import ip_address, ip_network
import json

from sqlalchemy import CheckConstraint, Index, Integer, String, delete, func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Mapped, mapped_column

from .db import Base
from .errors import DomainError


MAX_BUCKETS = 16384  # more rows than the two database totals can add in one minute, so a flood cannot fill the table
PURGE_BATCH = 512


class RateBucket(Base):
    __tablename__ = "enterprise_rate_buckets"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    window: Mapped[int] = mapped_column(Integer)
    hits: Mapped[int] = mapped_column(Integer)
    __table_args__ = (Index("ix_enterprise_rate_window", "window"),
                      CheckConstraint('"window" >= 0 AND hits >= 0', name="ck_enterprise_rate_bucket"))


@dataclass(frozen=True)
class Limits:
    account: int = 5
    tenant: int = 100
    device: int = 12
    network: int = 90
    global_: int = 250  # one tenant, for each kind of traffic
    wide: int = 180  # one IPv6 /48, below global_ so that it cannot stop a tenant alone
    database: int = 2500  # all tenants that share the database, for each kind of traffic

    def __post_init__(self):
        if any(type(value) is not int or not 1 <= value <= 10000 for value in vars(self).values()):
            raise ValueError("Invalid shared rate limit")


def _network(peer: str) -> tuple[str, str | None]:
    """The network that one customer usually has, and for IPv6 also the larger one that a site can have."""
    try:
        address = ip_address(peer)
    except ValueError:
        return "unresolved", None
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.version == 6:
        return str(ip_network((address, 64), strict=False)), str(ip_network((address, 48), strict=False))
    return str(address), None


class SharedRateLimiter:
    """Caller supplies a normalized account, verified tenant and device, and the gateway's trusted peer address."""

    def __init__(self, database, key: bytes, limits=Limits(), *, sqlite_test_clock=None):
        if type(key) is not bytes or len(key) < 32:
            raise ValueError("Rate bucket keys must be separately commissioned")
        dialect = database.engine.dialect.name
        if dialect not in ("postgresql", "sqlite") or (dialect == "sqlite") != (sqlite_test_clock is not None):
            raise ValueError("Shared admission requires PostgreSQL except in explicit SQLite tests")
        self.database, self.key, self.limits, self.clock = database, key, limits, sqlite_test_clock
        self.insert = sqlite_insert if self.clock else pg_insert

    def _key(self, *parts):
        canonical = json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode("ascii")
        return hmac.new(self.key, b"rootsentinel-enterprise-rate-v1\x00" + canonical, sha256).hexdigest()

    def _window(self, s):
        timestamp = self.clock() if self.clock is not None else s.scalar(select(func.clock_timestamp())).timestamp()
        return int(timestamp) // 60

    def _peer_keys(self, peer, kind="network"):
        if type(peer) is not str or not 0 < len(peer) <= 254:
            raise DomainError("RATE_INPUT_INVALID", 422)
        narrow, wide = _network(peer)
        keys = {self._key(kind, narrow): self.limits.network}
        if wide is not None:
            keys[self._key(kind + "-wide", wide)] = self.limits.wide
        return keys

    def _identity_keys(self, account, tenant, device):
        if any(type(value) is not str or not 0 < len(value) <= 254 for value in (account, tenant)) \
                or (device is not None and (type(device) is not str or not 0 < len(device) <= 128)):
            raise DomainError("RATE_INPUT_INVALID", 422)
        keys = {self._key("account", account.casefold()): self.limits.account,
                self._key("tenant", tenant): self.limits.tenant}
        if device is not None:
            keys[self._key("device", tenant, device)] = self.limits.device
        return keys

    def admit_peer(self, peer: str, tenant: str) -> None:
        """A caller that has not proved who it is: only the buckets of anonymous traffic, for its network and in total."""
        self._charge(self._peer_keys(peer), "global", tenant)

    def admit_identity(self, *, account: str, tenant: str, device: str | None) -> None:
        """After authentication: the buckets of the identity and the total of authenticated traffic."""
        self._charge(self._identity_keys(account, tenant, device), "authenticated-global", tenant)

    def admit(self, *, account: str, tenant: str, device: str | None, peer: str) -> None:
        """An authenticated caller, with its network. Anonymous traffic from that network does not spend this bucket."""
        self._charge(self._peer_keys(peer, "authenticated-network") | self._identity_keys(account, tenant, device),
                     "authenticated-global", tenant)

    def authenticated(self, peer: str, tenant: str, check):
        """The result of ``check``. A caller that fails it is charged as anonymous traffic, so a flood of strangers
        cannot turn away a caller that can prove who it is."""
        try:
            return check()
        except DomainError as error:
            if error.status in (401, 403):
                self.admit_peer(peer, tenant)
            raise

    def _charge(self, keys, total, tenant):
        """The two kinds of traffic share no key, so neither waits for or spends the limit of the other. Each has one total for
        the database and one for the tenant, so a busy tenant or a flood at one tenant leaves room for the others."""
        global_key = self._key(total)
        keys = keys | {self._key(total, tenant): self.limits.global_}
        refused = False
        with self.database.transaction() as s:
            # Global row serialization prevents races between dimensions and bounds cardinality at creation.
            seed_window = self._window(s)
            s.execute(self.insert(RateBucket).values(key=global_key, window=seed_window, hits=0).on_conflict_do_nothing())
            global_row = s.scalar(select(RateBucket).where(RateBucket.key == global_key).with_for_update())
            window = self._window(s)
            if window < global_row.window:
                raise DomainError("RATE_CLOCK_UNAVAILABLE", 503)
            if global_row.window < window:
                global_row.window, global_row.hits = window, 0
            if global_row.hits >= self.limits.database:
                refused = True
            else:
                current = {row.key: row for row in s.scalars(select(RateBucket).where(
                    RateBucket.key.in_(keys)).order_by(RateBucket.key).with_for_update())}
                refused = any(row.window > window or (row.window == window and row.hits >= keys[key])
                              for key, row in current.items())
                if not refused:
                    missing = keys.keys() - current.keys()
                    if missing:
                        count = s.scalar(select(func.count()).select_from(RateBucket))
                        if count + len(missing) > MAX_BUCKETS:
                            stale = select(RateBucket.key).where(RateBucket.window < window, RateBucket.key != global_key,
                                                                 RateBucket.key.not_in(keys))
                            # The other kind of traffic may be using a stale row right now. Leave locked rows alone.
                            chosen = s.scalars(stale.order_by(RateBucket.window, RateBucket.key).limit(PURGE_BATCH)
                                               .with_for_update(skip_locked=True)).all()
                            pruned = s.execute(delete(RateBucket).where(RateBucket.key.in_(chosen))).rowcount
                            if count - pruned + len(missing) > MAX_BUCKETS:
                                raise DomainError("RATE_CAPACITY", 429)
                        s.add_all(RateBucket(key=key, window=window, hits=1) for key in sorted(missing))
                    for row in current.values():
                        row.hits = row.hits + 1 if row.window == window else 1
                        row.window = window
                    global_row.hits += 1
        if refused:
            raise DomainError("ENTERPRISE_RATE_LIMIT", 429)
