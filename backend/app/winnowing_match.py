"""Registry persistence and bounded matching for rs-winnowing-v1."""
from collections import defaultdict
from dataclasses import dataclass

from sqlalchemy import String, any_, bindparam, func, insert, select
from sqlalchemy.dialects.postgresql import ARRAY

from . import winnowing as win
from .errors import DomainError, Indeterminate
from .models import Asset, AssetVersion, AssetWinnowingDigest, AssetWinnowingProfile
from .schemas import ProfileEvidence, ProfileMatch
from .synthetic import visitor_scope


def for_registry(data):
    # Registration has its own input limit and stores only distinct digests.
    keys = set()
    for _, digest in win.selected_fingerprints(data):
        keys.add(digest)
        if len(keys) > win.MAX_VERSION_KEYS:
            raise DomainError("WINNOWING_REGISTRY_LIMIT", 422)
    return keys


def store(s, version_id, keys):
    # Registry mutations hold the singleton lock through commit.
    count = len(keys)
    used = s.scalar(select(func.coalesce(func.sum(AssetWinnowingProfile.digest_count), 0)))
    if count > win.MAX_VERSION_KEYS or used + count > win.MAX_REGISTRY_KEYS:
        raise DomainError("WINNOWING_REGISTRY_LIMIT", 422)
    s.add(AssetWinnowingProfile(version_id=version_id, digest_count=count))
    s.flush()
    keys = sorted(keys)
    for start in range(0, count, 1000):
        s.execute(insert(AssetWinnowingDigest), [
            {"version_id": version_id, "digest": digest} for digest in keys[start:start + 1000]
        ])


def missing_current(s):
    return s.execute(select(Asset.id, AssetVersion.number).join(AssetVersion)
        .outerjoin(AssetWinnowingProfile).where(
            Asset.retired.is_(False), Asset.current_version == AssetVersion.number,
            AssetWinnowingProfile.version_id.is_(None), *visitor_scope(s),
        ).order_by(Asset.id).limit(1)).first()


def candidates(s, keys):
    candidates = defaultdict(list)
    if not keys:
        return candidates
    digest = AssetWinnowingDigest.digest
    query = select(digest, AssetWinnowingDigest.version_id, AssetVersion.asset_id).select_from(AssetWinnowingDigest) \
        .join(AssetVersion, AssetVersion.id == AssetWinnowingDigest.version_id).join(Asset).where(
            Asset.retired.is_(False), Asset.current_version == AssetVersion.number, *visitor_scope(s),
        )
    keys = sorted(keys)
    if s.get_bind().dialect.name == "postgresql":
        predicates = (digest == any_(bindparam("keys", keys, type_=ARRAY(String(64)))),)
    else:
        predicates = (digest.in_(keys[start:start + 900]) for start in range(0, len(keys), 900))
    versions = set()
    remaining = win.MAX_ROWS
    for predicate in predicates:
        for key, version, asset in s.execute(query.where(predicate).limit(remaining + 1)):
            remaining -= 1
            versions.add(version)
            if remaining < 0 or len(versions) > win.MAX_VERSIONS:
                raise Indeterminate("WINNOWING_LIMIT")
            candidates[key].append((version, asset))
    return candidates


@dataclass(slots=True)
class Expansion:
    remaining: int

    def charge(self, count):
        self.remaining -= count
        if self.remaining < 0:
            raise Indeterminate("WINNOWING_LIMIT")


def evidence(fingerprint, rows, expansion):
    from .profiles import merged

    groups = {}
    for digest, spans in fingerprint.spans.items():
        for version, asset in rows.get(digest, ()):
            expansion.charge(len(spans))
            _, keys, intervals = groups.setdefault(version, (asset, set(), []))
            keys.add(digest)
            intervals.extend(spans)
    matches, digests = [], {}
    for version, (asset, keys, intervals) in sorted(groups.items()):
        runs = merged(intervals)
        covered = sum(end - start for start, end in runs)
        digests[version] = keys
        matches.append(ProfileMatch(
            asset_id=asset, version_id=version, matched_bytes=covered, matched_chunks=len(keys),
            distinct_fingerprints=len(keys), coverage={"numerator": covered, "denominator": fingerprint.size},
            intervals=runs,
        ))
    return ProfileEvidence(profile_id=win.PROFILE_ID, chunk_count=len(fingerprint.spans), matches=matches), digests


def match(s, fingerprint):
    return evidence(fingerprint, candidates(s, fingerprint.spans), Expansion(win.MAX_SPANS))[0]
