"""The layered evidence of rule set rs-policy-v4: decode the upload, match every decoded layer, combine per depth.

``rescan`` returns what ``policy.evaluate_v4`` needs and what the scan stores:

* ``layers``: one entry per distinct decoded content (by SHA-256) that matched something. Each has the evidence in
  the shape the v3 rules read, so ``evaluate_v3`` judges a layer exactly as it judges plain content.
* ``aggregates``: per decode depth, the matches of all runs at that depth combined per protected asset version, in
  the same shape. This closes the split attack: a file cut into pieces that are each below a threshold and each
  encoded on its own. Depths are never combined with each other, and never with the original upload.
* ``evidence``: the decoded entries shown to the analyst (aggregates first), at most MAX_DECODED_ENTRIES. Trimming
  happens after the decision, which is computed on everything.

How the counting mirrors rs-policy-v3. On plain content v3 counts, per protected version, the bytes of the
submitted file that matched: every position where a protected chunk occurs counts, so a chunk that occurs ten
times counts ten times, and overlapping content-defined chunks count once. An aggregate counts the same thing:
the sum over the runs at one depth of that run's matched bytes. Several decodings of one encoded run (alignment
variants) are alternatives, not additions: the run contributes its best variant. Identical decoded segments are
matched once and counted once per run they appear in.
"""
from collections import defaultdict
from hashlib import sha256
from typing import NamedTuple

from . import rescan
from .canaries import CANARY_ID, token_hash
from .profiles import CDC_ID, FIXED_ID, merged
from .rescan_match import cdc_evidence, canary_evidence, fetch_rows, fixed_matches, layer_keys, registered_lengths
from .schemas import (Coverage, DetectionView, EncodingInfo, ManifestView, MatchView, ProfileEvidence, ProfileMatch)

MAX_DECODED_ENTRIES = 64
NOT_COMPUTED = "0" * 64          # layer views are internal; their manifest is not a fingerprint of the layer
COUNTED = (FIXED_ID, CDC_ID)     # the profiles whose matches an aggregate can combine
ORDER = (FIXED_ID, CDC_ID, CANARY_ID)


class Instance(NamedTuple):
    index: int
    parent: int | None
    run: tuple[int, int]
    span: tuple[int, int]
    variant: str
    shift: int
    depth: int
    length: int
    digest: str

    def order(self):
        return (self.depth, self.span[0], self.run[0], self.shift, self.index)


class Layer(NamedTuple):
    digest: str
    view: DetectionView
    first: Instance
    occurrences: int


class RescanResult(NamedTuple):
    layers: list[Layer]
    aggregates: list[DetectionView]
    evidence: list[ProfileEvidence]
    omitted: int = 0
    limit_exceeded: bool = False


EMPTY = RescanResult([], [], [])
LIMIT = RescanResult([], [], [], limit_exceeded=True)


class _Sum:
    """Matches per protected version, with the number of runs that contributed, their decoded size and chunks."""
    __slots__ = ("matches", "count", "size", "chunks")

    def __init__(self):
        self.matches, self.count, self.size, self.chunks = {}, 0, 0, 0

    def add(self, other):
        for version, (asset, matched, pieces) in other.matches.items():
            held = self.matches.get(version)
            self.matches[version] = (asset, held[1] + matched, held[2] + pieces) if held else (asset, matched, pieces)
        self.count += other.count
        self.size += other.size
        self.chunks += other.chunks

    def best(self, other):
        """Alternatives: keep the larger count per version."""
        for version, (asset, matched, pieces) in other.matches.items():
            held = self.matches.get(version)
            if held is None or matched > held[1]:
                self.matches[version] = (asset, matched, pieces)
        self.count, self.size, self.chunks = max(self.count, other.count), max(self.size, other.size), max(self.chunks, other.chunks)


def _manifest(size, digest, chunks) -> ManifestView:
    return ManifestView(spec_version=1, profile_id=FIXED_ID, file_size=size, chunk_size=1024, chunk_count=chunks,
                        file_sha256=digest, merkle_root=NOT_COMPUTED)


def _fixed_profile(matches: list[MatchView], chunks: int) -> ProfileEvidence:
    return ProfileEvidence(profile_id=FIXED_ID, chunk_count=chunks, matches=[
        ProfileMatch(asset_id=m.asset_id, version_id=m.version_id, matched_bytes=m.matched_bytes, matched_chunks=len(m.intervals),
                     coverage=m.coverage, intervals=merged(m.intervals)) for m in matches])


def layer_view(keys, rows, revision, digest):
    """Match one transformed view independently. Its placeholder Merkle root stays internal."""
    fixed = fixed_matches(keys, rows)
    evidence = [_fixed_profile(fixed, keys.fixed_count), cdc_evidence(keys, rows), canary_evidence(keys, rows)]
    return DetectionView(manifest=_manifest(keys.size, digest, keys.fixed_count), registry_revision=revision,
                         matches=fixed, profiles=evidence)


class Decoded(NamedTuple):
    """The decode step's result: the segments, or the fact that the decoded bytes exceeded the budget. Single use:
    ``rescan_upload`` empties the list once the keys are built, so the decoded bytes are not held during the lookups."""
    segments: list
    limit_exceeded: bool = False


def decode_upload(data: bytes, *, budget: int | None = None) -> Decoded:
    """The pure first step of ``rescan_upload``. It takes bytes only: it reads no registry row, session or setting, so a
    caller runs it before taking the registry lock (``rescan.decode_layers`` is pure; tests/test_rescan_escapes.py)."""
    try:
        return Decoded(rescan.decode_layers(data, budget=budget))
    except rescan.RescanLimitExceeded:
        return Decoded([], True)


def rescan_upload(s, data: bytes, revision: int, *, budget: int | None = None, gate: bool = True,
                  decoded: Decoded | None = None) -> RescanResult:
    """Decode ``data`` (unless the caller already did, with ``decode_upload``), match every decoded layer in a constant
    number of queries and combine per depth. ``gate`` is the key length gate (see rescan_match); with it off every key is
    built and sent, which gives the same result. From the first query on, the caller holds the registry lock."""
    decoded = decode_upload(data, budget=budget) if decoded is None else decoded
    if decoded.limit_exceeded:
        return LIMIT
    segments = decoded.segments
    if not segments:
        return EMPTY
    lengths = registered_lengths(s) if gate else None
    parents = {segment.parent for segment in segments if segment.parent is not None}
    instances: list[Instance] = []
    keys_of: dict = {}
    by_content: dict = {}
    for segment in segments:
        known = by_content.get(segment.data)
        if known is None:
            keys = layer_keys(segment.data, lengths)
            known = by_content[segment.data] = (sha256(segment.data).hexdigest() if keys.live else None, keys)
            if known[0] is not None:
                keys_of.setdefault(known[0], keys)
        digest = known[0]
        if digest is None:
            if segment.index not in parents:
                continue                 # nothing here can match and nothing was found inside it: no instance needed
            digest = "-"                 # a segment that cannot match itself but holds segments that may
        instances.append(Instance(segment.index, segment.parent, segment.run, segment.span, segment.variant, segment.shift,
                                  segment.depth, len(segment.data), digest))
    segments.clear()          # a Decoded is single use: release the decoded bytes before the lookups
    del by_content
    if not keys_of:
        return EMPTY
    rows = fetch_rows(s, list(keys_of.values()))
    layers: dict[str, tuple[DetectionView, dict]] = {}
    for digest, keys in keys_of.items():
        if not _hit(keys, rows):
            continue
        view = layer_view(keys, rows, revision, digest)
        if not (view.matches or any(profile.matches for profile in view.profiles)):
            continue
        layers[digest] = (view, {e.profile_id: {m.version_id: (m.asset_id, m.matched_bytes, m.matched_chunks) for m in e.matches}
                                 for e in view.profiles})
    if not layers:
        return EMPTY
    occurrences: dict[str, list[Instance]] = defaultdict(list)
    for instance in instances:
        if instance.digest in layers:
            occurrences[instance.digest].append(instance)
    ordered = sorted(((min(found, key=Instance.order), len(found), digest) for digest, found in occurrences.items()),
                     key=lambda item: item[0].order())
    result_layers = [Layer(digest, layers[digest][0], first, count) for first, count, digest in ordered]
    views, entries = _aggregates(instances, layers)
    for layer in result_layers:
        for profile in layer.view.profiles:
            if profile.matches:
                entries.append(profile.model_copy(update={"encoding": EncodingInfo(
                    depth=layer.first.depth, variant=layer.first.variant, shift=layer.first.shift,
                    encoded_span=layer.first.span, decoded_length=layer.first.length, occurrences=layer.occurrences)}))
    omitted = max(0, len(entries) - MAX_DECODED_ENTRIES)
    shown = entries[:MAX_DECODED_ENTRIES]
    if omitted and shown:
        shown[-1] = shown[-1].model_copy(update={"encoding": shown[-1].encoding.model_copy(update={"omitted_after": omitted})})
    return RescanResult(result_layers, views, shown, omitted)


def _hit(keys, rows) -> bool:
    return (bool(keys.sha256) and keys.sha256 in rows.exact or any(c[2] in rows.fixed for c in keys.fixed) or any(c[2] in rows.cdc for c in keys.cdc)
            or any(canary_hash in rows.canary for canary_hash in _hashes(keys)))


def _hashes(keys):
    return [token_hash(token) for token in keys.candidates]


def _aggregates(instances, layers):
    """Per depth: the combined matches of all runs at that depth. Returns the views the rules evaluate and the
    evidence entries to show. A depth with fewer than two contributing runs has nothing to combine."""
    groups: dict = {}
    children: dict = defaultdict(list)
    for instance in instances:
        key = (instance.parent, instance.run)
        if key not in groups:
            groups[key] = []
            children[instance.parent].append(key)
        groups[key].append(instance)
    pieces = {digest: counts for digest, (_, counts) in layers.items()}
    views_of = {digest: view for digest, (view, _) in layers.items()}

    def leaf(instance, profile) -> _Sum:
        total = _Sum()
        found = pieces[instance.digest][profile]
        total.matches = dict(found)
        total.count = 1
        total.size = instance.length
        total.chunks = _chunk_count(views_of[instance.digest], profile)
        return total

    def combine(keys, target, profile) -> _Sum:
        total = _Sum()
        for key in keys:
            best = _Sum()
            for instance in groups[key]:
                if instance.depth == target:
                    if pieces.get(instance.digest, {}).get(profile):
                        best.best(leaf(instance, profile))
                elif children.get(instance.index):
                    best.best(combine(children[instance.index], target, profile))
            total.add(best)
        return total

    views, entries = [], []
    depths = sorted({i.depth for i in instances})
    for depth in depths:
        sums = {profile: combine(children[None], depth, profile) for profile in COUNTED}
        if not any(total.count >= 2 for total in sums.values()):
            continue
        evidence = {}
        for profile, total in sums.items():
            matches = [ProfileMatch(asset_id=asset, version_id=version, matched_bytes=matched, matched_chunks=count,
                                    coverage=Coverage(numerator=matched, denominator=max(total.size, matched)), intervals=[])
                       for version, (asset, matched, count) in sorted(total.matches.items())] if total.count >= 2 else []
            evidence[profile] = ProfileEvidence(profile_id=profile, chunk_count=total.chunks, matches=matches)
            if matches:
                entries.append(evidence[profile].model_copy(update={"encoding": EncodingInfo(
                    depth=depth, occurrences=total.count, aggregate=True)}))
        fixed = [MatchView(asset_id=m.asset_id, version_id=m.version_id, exact=False, matched_bytes=m.matched_bytes,
                           coverage=m.coverage, intervals=[], blocks=[]) for m in evidence[FIXED_ID].matches]
        views.append(DetectionView(manifest=_manifest(0, NOT_COMPUTED, 0), registry_revision=0, matches=fixed,
                                   profiles=[evidence[FIXED_ID], evidence[CDC_ID], ProfileEvidence(profile_id=CANARY_ID, chunk_count=0, matches=[])]))
    return views, entries


def _chunk_count(view: DetectionView, profile: str) -> int:
    return next(e.chunk_count for e in view.profiles if e.profile_id == profile)
