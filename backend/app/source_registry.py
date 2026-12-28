"""Indexed, version-bound source profiles and authenticated backfill."""

from collections import defaultdict

from sqlalchemy import func, select
from sqlalchemy.orm import aliased

from . import source_fingerprints as source
from .errors import DomainError, Indeterminate
from .models import Asset, AssetSourceDigest, AssetSourceProfile, AssetVersion, RegistryRevision
from .profile_readiness import check_readiness, verify_original
from .registry import bound_lock_wait, lock_state
from .rescan_match import fetch_indexed
from .schemas import ProfileEvidence, ProfileMatch, SourceMatchInfo
from .synthetic import visitor_scope


ROW_LIMIT = 16_384


def readiness(s, revision):
    historic = aliased(AssetVersion)
    enrolled = select(AssetSourceProfile.version_id).join(historic, historic.id == AssetSourceProfile.version_id).where(
        historic.asset_id == Asset.id, AssetSourceProfile.profile_id == source.PROFILE_ID).correlate(Asset).exists()
    rows = s.execute(select(AssetVersion.id, AssetSourceProfile.version_id).join(Asset, Asset.id == AssetVersion.asset_id)
                     .outerjoin(AssetSourceProfile, (AssetSourceProfile.version_id == AssetVersion.id)
                                & (AssetSourceProfile.profile_id == source.PROFILE_ID))
                     .where(Asset.retired.is_(False), Asset.current_version == AssetVersion.number, enrolled,
                            *visitor_scope(s)).limit(ROW_LIMIT + 1)).all()
    if len(rows) > ROW_LIMIT:
        raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED")
    return check_readiness(source.PROFILE_ID, revision, (current for current, _ in rows),
                           (indexed for _, indexed in rows if indexed is not None))


def unindexed(s):
    """The number of current assets that never had a source profile for their current version. rs-policy-v8 cannot
    recognise a renamed copy of them, and nothing else in a decision says so."""
    indexed = select(AssetSourceProfile.version_id).where(AssetSourceProfile.version_id == AssetVersion.id,
                                                          AssetSourceProfile.profile_id == source.PROFILE_ID).exists()
    return s.scalar(select(func.count()).select_from(Asset).join(AssetVersion, (AssetVersion.asset_id == Asset.id)
                                                                 & (AssetVersion.number == Asset.current_version))
                    .where(Asset.retired.is_(False), Asset.synthetic.is_(False), ~indexed))


def backfill(s, actor, asset_id, version_number, data):
    actor.require("ADMIN")
    if len(data) > source.MAX_BYTES:
        raise DomainError("SOURCE_INSPECTION_EXHAUSTED", 413)
    bound_lock_wait(s)
    state = lock_state(s)
    asset = s.get(Asset, asset_id)
    if asset is None:
        raise DomainError("NOT_FOUND", 404)
    if asset.synthetic or asset.retired or asset.current_version != version_number:
        raise DomainError("ASSET_VERSION_CONFLICT", 409)
    version = s.scalar(select(AssetVersion).where(AssetVersion.asset_id == asset_id, AssetVersion.number == version_number))
    if version is None:
        raise Indeterminate("REGISTRY_UNAVAILABLE")
    verify_original(version, data)
    if s.get(AssetSourceProfile, (version.id, source.PROFILE_ID)) is not None:
        return version.id, state.revision, False
    try:
        prepared = source.fingerprint(data)
    except Indeterminate as error:
        raise DomainError(error.code, 422) from None
    s.add(AssetSourceProfile(version_id=version.id, profile_id=source.PROFILE_ID))
    s.flush()
    digests = {("token", item.digest) for item in prepared.windows} | {("structure", digest) for digest in prepared.structures}
    s.add_all(AssetSourceDigest(version_id=version.id, profile_id=source.PROFILE_ID, kind=kind, digest=digest)
              for kind, digest in sorted(digests))
    state.revision += 1
    s.add(RegistryRevision(number=state.revision, actor_id=actor.id, asset_id=asset.id, action="PROFILE_ADDED"))
    s.flush()
    return version.id, state.revision, True


def match_view(s, candidate, size, charge):
    indexed = defaultdict(lambda: (set(), set()))
    assets = {}
    remaining = ROW_LIMIT
    groups = (("token", {item.digest for item in candidate.windows}), ("structure", candidate.structures))
    for index, (kind, digests) in enumerate(groups):
        charge(work=1 + len(digests))

        def query(predicate):
            return (select(AssetSourceDigest.version_id, AssetVersion.asset_id, AssetSourceDigest.digest)
                    .join(AssetVersion, AssetVersion.id == AssetSourceDigest.version_id)
                    .join(Asset, Asset.id == AssetVersion.asset_id)
                    .where(AssetSourceDigest.profile_id == source.PROFILE_ID, AssetSourceDigest.kind == kind,
                           predicate, Asset.retired.is_(False), Asset.current_version == AssetVersion.number,
                           *visitor_scope(s)).order_by(AssetSourceDigest.version_id, AssetSourceDigest.digest))

        try:
            rows = fetch_indexed(s, AssetSourceDigest.digest, digests, query, remaining)
        except Indeterminate:
            raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED") from None
        charge(work=len(rows))
        remaining -= len(rows)
        for version, asset, digest in rows:
            indexed[version][index].add(digest)
            assets[version] = asset
    matches = []
    for version, (tokens, structures) in sorted(indexed.items()):
        charge(work=len(candidate.windows) + len(candidate.structures))
        result = source.match(candidate, tokens, structures)
        if not result.qualifies(candidate.tokens):
            continue
        charge(evidence=1 + len(result.intervals))
        covered = sum(end - start for start, end in result.intervals)
        matches.append(ProfileMatch(asset_id=assets[version], version_id=version, matched_bytes=covered,
                                    matched_chunks=result.distinct, distinct_fingerprints=result.distinct,
                                    intervals=list(result.intervals), coverage={"numerator": covered, "denominator": size},
                                    source=SourceMatchInfo(matched_tokens=result.matched_tokens, total_tokens=candidate.tokens,
                                                           structural_matches=result.structural_matches)))
    return ProfileEvidence(profile_id=source.PROFILE_ID, chunk_count=len(candidate.windows), matches=matches)
