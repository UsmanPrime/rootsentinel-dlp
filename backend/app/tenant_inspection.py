"""Bounded transformed views matched exclusively against the scoped tenant registry."""

from dataclasses import replace
from functools import partial
from hashlib import sha256
import re

from sqlalchemy import select, tuple_

from .content_views import Inspection
from .encoded_runs import encoded_runs
from .enterprise_archives import archive_kind
from .enterprise_encoded import RUN_TRANSFORMS, SHORT, is_opaque_picture
from .enterprise_inspect import DOCUMENT_WALL_SECONDS, LIMITS, InspectionClock, _document_mode, _extract
from .enterprise_jobs import ScanResult, TenantAsset
from .enterprise_text import _encoding, _valid_utf8
from .errors import Indeterminate
from .rescan import find_runs, variants
from .split_canaries import holds_marker


EXACT = "rs-enterprise-exact-v1"
STRUCTURED = "rs-enterprise-structured-v2"
FORMATS = ("pdf", "docx", "png", "py")
_BASE64 = re.compile(rb"[A-Za-z0-9+/]+={0,2}")
_ONE_CASE_HEX = re.compile(rb"[0-9a-f]+|[0-9A-F]+")
POOLED_BELOW = 4096
POOL_ID = "rs-base64-pool-v1"
VALUE_POOL_ID = "rs-value-pool-v1"
LOOKUP_BATCH = 500
_BASE64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _check_padding(data):
    """A whole view that claims padded Base64 must be canonical, on one line or on several."""
    data = data.rstrip(b"\r\n")
    if data.endswith(b"="):
        data = data.translate(None, b"\r\n")
    padding = 2 if data.endswith(b"==") else int(data.endswith(b"="))
    if (padding and len(data) >= 32 and len(data) % 4 == 0 and _BASE64.fullmatch(data)
            and _BASE64_ALPHABET.index(data[-padding - 1]) & ((1 << (2 * padding)) - 1)):
        raise Indeterminate("INSPECTION_MALFORMED")


def derive_base64(inspection, view, *, pooled, pictures=None, pieces=None):
    """Decode every Base64 run that the rs-policy-v4 decoder finds: wrapped, embedded, escaped, URL-safe or unpadded.

    A run without padding decodes at four alignments and three of them are noise. Text, containers and large results
    become views of their own. Small unreadable results share one view, so that long identifiers and hashes in
    ordinary files do not use up the object budget. ``pooled`` maps the size and digest of each shared result to
    that view, which keeps exact matching complete. An embedded file is treated like the same file uploaded directly:
    a PNG, PDF or DOCX needs the document parser, and any other picture is matched by its bytes and counted in ``pictures``.
    ``pieces`` keeps which results belong to which run, so that a file in several pieces can be put together.
    """
    data = view.data
    inspection.charge(work=len(data))
    _check_padding(data)
    children, shared, seen, ordinal, runs = [], [], set(), 0, []
    for run in find_runs(data):
        if _ONE_CASE_HEX.fullmatch(run.text):
            continue  # a digest or identifier: encoded content of 24 bytes or more does not stay within 16 symbols
        inspection.charge(work=4 * len(run.text))
        alternatives = []
        runs.append(alternatives)
        for _, decoded in variants(run):
            identity = len(decoded), sha256(decoded).hexdigest()
            alternatives.append(identity[1])
            if identity in seen:
                continue
            seen.add(identity)
            if (len(decoded) < POOLED_BELOW and not _valid_utf8(decoded) and _encoding(decoded) is None
                    and archive_kind(decoded) is None and _document_mode(decoded, "") is None):
                shared.append((identity, decoded))
                if pictures is not None and is_opaque_picture(decoded):
                    pictures.add(identity[1])
                continue
            children.append(inspection.derive(view, "rs-base64-v1", ordinal, len(decoded), lambda _, raw=decoded: raw,
                                              parent_span=(run.start, run.end)))
            ordinal += 1
    if pieces is not None and runs:
        pieces.views.setdefault(view.provenance.sha256, (view.provenance.id, runs))
    if shared:
        inspection.charge(evidence=len(shared))
        size = sum(len(raw) + 1 for _, raw in shared)
        pool = inspection.derive(view, POOL_ID, 0, size, lambda _: b"".join(raw + b"\n" for _, raw in shared))
        for identity, _ in shared:
            pooled.setdefault(identity, pool.provenance.id)
        if pieces is not None:
            pieces.pools[pool.provenance.sha256] = [(len(raw), identity[1]) for identity, raw in shared]
        children.append(pool)
    return children


def registered(session, tenant, identities):
    """Those of the given sizes and digests that belong to a protected file."""
    found = set()
    for start in range(0, len(identities), LOOKUP_BATCH):
        found.update((size, digest) for size, digest in session.execute(select(TenantAsset.size, TenantAsset.sha256).where(
            TenantAsset.tenant_id == tenant, TenantAsset.retired.is_(False),
            tuple_(TenantAsset.size, TenantAsset.sha256).in_(identities[start:start + LOOKUP_BATCH]))))
    return found


def derive_values(inspection, view, whole=None, *, pooled, pictures, sizes, known, check_time):
    """The hexadecimal and Base32 values inside a view. ``whole`` is the view of the same content decoded as a whole.

    Ordinary files hold thousands of hashes. So a value is first looked up by its size and digest, and a short one that is
    not registered is kept only when it is text or holds the start of a canary. The kept ones share one view, which is
    inspected like any other. A result of 256 bytes or more that can be opened becomes a view of its own."""
    data = view.data
    inspection.charge(work=len(data))
    children, kept, lookups, seen = [], [], [], set()
    if whole is not None:
        seen.add((whole.provenance.size, whole.provenance.sha256))
    for number, (name, span, decoded) in enumerate(encoded_runs(data)):
        if number % 128 == 0:
            check_time()
        inspection.charge(work=2 * len(decoded))
        size = len(decoded)
        keep = size >= SHORT or holds_marker(decoded) or _valid_utf8(decoded)
        if not keep and size not in sizes:
            continue
        identity = size, sha256(decoded).hexdigest()
        if identity in seen:
            continue
        seen.add(identity)
        if size >= SHORT and (_valid_utf8(decoded) or size >= POOLED_BELOW or _encoding(decoded) is not None
                              or archive_kind(decoded) is not None or _document_mode(decoded, "") is not None):
            children.append(inspection.derive(view, RUN_TRANSFORMS[name], number, size, lambda _, raw=decoded: raw, parent_span=span))
            continue
        if size >= SHORT and is_opaque_picture(decoded):
            pictures.add(identity[1])
        if size in sizes:
            lookups.append(identity)
        kept.append((identity, decoded, keep))
    if lookups:
        inspection.charge(work=len(lookups))
        found = known(lookups)
        check_time()
    else:
        found = set()
    shared = [(identity, decoded) for identity, decoded, keep in kept if keep or identity in found]
    if shared:
        inspection.charge(evidence=1 + len(found))
        size = sum(len(raw) + 1 for _, raw in shared)
        pool = inspection.derive(view, VALUE_POOL_ID, 0, size, lambda _: b"".join(raw + b"\n" for _, raw in shared))
        for identity in found:
            pooled.setdefault(identity, pool.provenance.id)
        children.append(pool)
    return children


def _with_lineage(result, inspection):
    views = {view.provenance.id: view.provenance for view in inspection.views}
    chain = []
    cursor = result.view_id
    while cursor is not None:
        view = views[cursor]
        chain.append({"id": view.id, "transform": view.transform_id, "ordinal": view.ordinal, "size": view.size})
        cursor = view.parent_id
    inspection.charge(evidence=len(chain))
    return replace(result, view_lineage=list(reversed(chain)))


def inspect_tenant(session, tenant, data, *, format_hint=None, document_extractor=None, parts=None, headers=(), metrics=None,
                   seconds=DOCUMENT_WALL_SECONDS):
    clock = InspectionClock(document_extractor, seconds)
    check_time = clock.check

    try:
        inspection = Inspection(data, LIMITS)
        from .tenant_indicators import Pieces, match_indicators

        roots, pooled, pictures, pieces = [(inspection.root, format_hint)], {}, set(), Pieces()
        if parts is not None:
            roots = [(inspection.derive(inspection.root, "rs-mime-part-v1", ordinal, len(raw), lambda _, raw=raw: raw),
                      kind) for ordinal, (raw, kind) in enumerate(parts)]
            roots += [(inspection.derive(inspection.root, "rs-mime-header-v1", ordinal, len(raw), lambda _, raw=raw: raw),
                       None) for ordinal, raw in enumerate(headers)]
        sizes = frozenset(session.scalars(select(TenantAsset.size).where(
            TenantAsset.tenant_id == tenant, TenantAsset.retired.is_(False)).distinct()))
        values = partial(derive_values, pooled=pooled, pictures=pictures, sizes=sizes, known=partial(registered, session, tenant),
                         check_time=check_time)
        for root, kind in roots:
            _extract(inspection, check_time, f"upload.{kind}" if kind else "", clock.extractor,
                     root=root, additional_transform=partial(derive_base64, pooled=pooled, pictures=pictures, pieces=pieces),
                     encoded_values=values, require_documents=True)
        inspection.require_valid()
        hits = dict(pooled)
        for view in inspection.views:
            check_time()
            if view.provenance.transform_id not in (POOL_ID, VALUE_POOL_ID) and is_opaque_picture(view.data):  # the pool counted its own pictures
                pictures.add(view.provenance.sha256)
            hits.setdefault((view.provenance.size, view.provenance.sha256), view.provenance.id)
        inspection.charge(work=len(hits), evidence=len(hits))
        match = session.execute(select(TenantAsset.id, TenantAsset.size, TenantAsset.sha256).where(
            TenantAsset.tenant_id == tenant, TenantAsset.retired.is_(False),
            tuple_(TenantAsset.size, TenantAsset.sha256).in_(list(hits)),
        ).order_by(TenantAsset.id).limit(1)).first()
        check_time()
        if match is not None:
            asset, size, digest = match
            return _with_lineage(ScanResult("BLOCK", asset, view_id=hits[(size, digest)],
                                            uninspected_images=len(pictures)), inspection)
        indicator = match_indicators(session, tenant, inspection.views, inspection.charge, check_time,
                                     {root.provenance.id for root, kind in roots if kind == "py"}, pieces)
        if indicator:
            return _with_lineage(replace(indicator, uninspected_images=len(pictures)), inspection)
        return ScanResult("ALLOW", uninspected_images=len(pictures))
    except Indeterminate as error:
        if metrics is not None:
            if error.code == "DOCUMENT_TIMEOUT":
                metrics.record("parser_timeout", "refused")
            elif error.code == "DOCUMENT_EXHAUSTED":
                metrics.record("parser_exhausted", "refused")
            elif error.code.startswith("DOCUMENT"):
                metrics.record("parser", "refused")
            elif "EXHAUSTED" in error.code or "LIMIT" in error.code:
                metrics.record("scan", "refused")
        return ScanResult("INDETERMINATE")
