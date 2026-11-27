"""Prepare fingerprints before taking the registry lock and match all layers together."""
from collections import defaultdict
from dataclasses import dataclass

from . import winnowing as win, winnowing_match as matching
from .errors import Indeterminate
from .schemas import EncodingInfo, ProfileEvidence, ProfileMatch


class PreparationRequired(Exception):
    """The locked policy requires fingerprints that have not been prepared."""


@dataclass(frozen=True, slots=True)
class Occurrence:
    index: int
    parent: int | None
    run: tuple[int, int]
    span: tuple[int, int]
    variant: str
    shift: int
    depth: int
    length: int
    content: int


@dataclass(frozen=True, slots=True)
class Prepared:
    original: win.Fingerprints | None = None
    decoded: tuple[win.Fingerprints, ...] = ()
    occurrences: tuple[Occurrence, ...] = ()
    keys: frozenset[str] = frozenset()
    error: str | None = None


def prepare(data, decoded):
    budget = win.Budget()
    try:
        original = win.fingerprint(data, budget)
        positions = {}
        fingerprints, occurrences = [], []
        for segment in decoded.segments:
            if len(segment.data) < win.GRAM:
                # Descendants can only be shorter than their decoded parent.
                continue
            if len(occurrences) >= win.MAX_SPANS:
                raise Indeterminate("WINNOWING_LIMIT")
            content = positions.get(segment.data)
            if content is None:
                content = positions[segment.data] = len(fingerprints)
                fingerprints.append(win.fingerprint(segment.data, budget))
            occurrences.append(Occurrence(segment.index, segment.parent, segment.run, segment.span,
                                          segment.variant, segment.shift, segment.depth, len(segment.data), content))
        return Prepared(original, tuple(fingerprints), tuple(occurrences), frozenset(budget.keys or ()))
    except Indeterminate as error:
        return Prepared(error=error.code)


@dataclass(slots=True)
class Contribution:
    asset: str
    covered: int
    size: int
    digests: set[str]
    runs: int = 1

    def rank(self):
        return self.covered, len(self.digests), self.runs


def _combine(occurrences, contributions, target, expansion):
    groups = defaultdict(dict)
    for instance in occurrences:
        groups[instance.parent].setdefault(instance.run, []).append(instance)

    def walk(parent):
        total = {}
        for alternatives in groups[parent].values():
            best = {}
            for instance in alternatives:
                if instance.depth > target:
                    continue
                option = (contributions.get(instance.content, {}) if instance.depth == target
                          else walk(instance.index))
                for version, item in option.items():
                    expansion.charge(1)
                    if version not in best or item.rank() > best[version].rank():
                        best[version] = item
            for version, item in best.items():
                expansion.charge(len(item.digests))
                previous = total.get(version)
                if previous is None:
                    total[version] = Contribution(item.asset, item.covered, item.size, set(item.digests), item.runs)
                else:
                    previous.covered += item.covered
                    previous.size += item.size
                    previous.digests.update(item.digests)
                    previous.runs += item.runs
        return total

    return walk(None)


def evaluate_layers(s, prepared):
    if prepared.error:
        raise Indeterminate(prepared.error)
    if matching.missing_current(s):
        raise Indeterminate("WINNOWING_BACKFILL_REQUIRED")
    rows = matching.candidates(s, prepared.keys)
    expansion = matching.Expansion(win.MAX_SPANS)
    original, _ = matching.evidence(prepared.original, rows, expansion)
    if not prepared.decoded or not rows:
        return [original]
    contributions, layers = {}, {}
    for index, fingerprint in enumerate(prepared.decoded):
        evidence, digests = matching.evidence(fingerprint, rows, expansion)
        if evidence.matches:
            layers[index] = evidence
            contributions[index] = {m.version_id: Contribution(m.asset_id, m.matched_bytes, fingerprint.size,
                                                               digests[m.version_id]) for m in evidence.matches}

    if not layers:
        return [original]
    # At each ancestor, all descendants of an alignment are one alternative. Runs under
    # the same parent are disjoint by construction of rescan.find_runs.
    entries = [original]
    for depth in sorted({i.depth for i in prepared.occurrences}):
        totals = _combine(prepared.occurrences, contributions, depth, expansion)
        matches = [ProfileMatch(asset_id=item.asset, version_id=version, matched_bytes=item.covered,
                                matched_chunks=len(item.digests), distinct_fingerprints=len(item.digests),
                                intervals=[], coverage={"numerator": item.covered, "denominator": item.size})
                   for version, item in sorted(totals.items()) if item.runs >= 2]
        if matches:
            entries.append(ProfileEvidence(profile_id=win.PROFILE_ID, chunk_count=0, matches=matches,
                encoding=EncodingInfo(depth=depth, occurrences=max(item.runs for item in totals.values()), aggregate=True)))

    by_content = defaultdict(list)
    for instance in prepared.occurrences:
        if instance.content in layers:
            by_content[instance.content].append(instance)
    for content, occurrences in by_content.items():
        first = min(occurrences, key=lambda i: (i.depth, i.span[0], i.run[0], i.shift, i.index))
        entries.append(layers[content].model_copy(update={"encoding": EncodingInfo(
            depth=first.depth, variant=first.variant, shift=first.shift, encoded_span=first.span,
            decoded_length=first.length, occurrences=len(occurrences),
        )}))
    return entries
