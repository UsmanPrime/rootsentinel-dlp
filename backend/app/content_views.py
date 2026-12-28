"""Bounded inspection contract for opt-in policies."""

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from hashlib import sha256
import json
import re

from .errors import Indeterminate
from .schemas import DecisionView


CONTRACT_ID = "rs-content-view-v1"
TRANSFORM_ID = re.compile(r"[a-z][a-z0-9-]{0,60}-v[1-9][0-9]{0,5}")


class InspectionStatus(StrEnum):
    COMPLETE = "COMPLETE"
    UNSUPPORTED = "UNSUPPORTED"
    MALFORMED = "MALFORMED"
    EXHAUSTED = "EXHAUSTED"
    INCOMPLETE = "INCOMPLETE"


@dataclass(frozen=True)
class Limits:
    derived_bytes: int
    depth: int
    objects: int
    work: int
    evidence: int

    def __post_init__(self):
        if any(type(value) is not int or value < 0 for value in vars(self).values()):
            raise ValueError("Inspection limits must be nonnegative integers")


@dataclass(frozen=True)
class Provenance:
    id: str
    sha256: str
    size: int
    depth: int
    parent_id: str | None = None
    transform_id: str | None = None
    ordinal: int | None = None
    parent_span: tuple[int, int] | None = None


@dataclass(frozen=True)
class ContentView:
    provenance: Provenance
    data: bytes = field(repr=False)


def _view(data: bytes, *, parent=None, transform_id=None, ordinal=None, parent_span=None) -> ContentView:
    digest = sha256(data).hexdigest()
    parent_id = parent.id if parent else None
    coordinates = [CONTRACT_ID, parent_id, transform_id, ordinal, parent_span, len(data), digest]
    identity = sha256(json.dumps(coordinates, separators=(",", ":"), ensure_ascii=True).encode("ascii")).hexdigest()
    return ContentView(Provenance(identity, digest, len(data), parent.depth + 1 if parent else 0,
                                  parent_id, transform_id, ordinal, parent_span), data)


class Inspection:
    """A single, sticky ledger. Charge candidate objects and work before processing them."""

    def __init__(self, data: bytes, limits: Limits):
        self._remaining = vars(limits).copy()
        self._failure: InspectionStatus | None = None
        if type(data) is not bytes:
            self._refuse(InspectionStatus.INCOMPLETE)
        self.charge(work=len(data))
        self.root = _view(data)
        self._views = {self.root.provenance.id: self.root}
        self._occurrences: set[tuple[str, str, int]] = set()

    @property
    def views(self) -> tuple[ContentView, ...]:
        return tuple(self._views.values())

    def view(self, identifier: str) -> ContentView:
        return self._views[identifier]

    def _refuse(self, status: InspectionStatus):
        if self._failure is None:
            self._failure = status
        self.require_valid()

    def require_valid(self):
        if self._failure is not None:
            raise Indeterminate(f"INSPECTION_{self._failure}")

    def _reserve(self, *, derived_bytes=0, objects=0, work=0, evidence=0):
        self.require_valid()
        charges = {"derived_bytes": derived_bytes, "objects": objects, "work": work, "evidence": evidence}
        if any(type(value) is not int or value < 0 for value in charges.values()):
            self._refuse(InspectionStatus.INCOMPLETE)
        if any(value > self._remaining[name] for name, value in charges.items()):
            self._refuse(InspectionStatus.EXHAUSTED)
        for name, value in charges.items():
            self._remaining[name] -= value

    def charge(self, *, objects=0, work=0, evidence=0, derived_bytes=0):
        """Reserve candidate objects, parser or matcher work, evidence items and content kept without a view."""
        self._reserve(objects=objects, work=work, evidence=evidence, derived_bytes=derived_bytes)

    def remaining(self, dimension: str) -> int:
        self.require_valid()
        return self._remaining[dimension]

    def derive(self, parent: ContentView, transform_id: str, ordinal: int, size: int,
               produce: Callable[[int], bytes], *, parent_span: tuple[int, int] | None = None,
               exact_size: bool = True) -> ContentView:
        """Reserve the exact size or a conservative upper bound before running the producer."""
        source = parent.provenance
        if (self._views.get(source.id) is not parent or not isinstance(transform_id, str)
                or not TRANSFORM_ID.fullmatch(transform_id)
                or type(ordinal) is not int or not 0 <= ordinal < 2**63):
            self._refuse(InspectionStatus.INCOMPLETE)
        if parent_span is not None and (not isinstance(parent_span, tuple) or len(parent_span) != 2
                or any(type(value) is not int for value in parent_span)
                or not 0 <= parent_span[0] < parent_span[1] <= source.size):
            self._refuse(InspectionStatus.INCOMPLETE)
        occurrence = (source.id, transform_id, ordinal)
        if occurrence in self._occurrences:
            self._refuse(InspectionStatus.INCOMPLETE)
        if source.depth >= self._remaining["depth"]:
            self._refuse(InspectionStatus.EXHAUSTED)
        self._reserve(derived_bytes=size, objects=1, work=size)
        self._occurrences.add(occurrence)
        data = produce(size)
        self.require_valid()
        if type(data) is not bytes or len(data) > size or (exact_size and len(data) != size):
            self._refuse(InspectionStatus.INCOMPLETE)
        self._remaining["derived_bytes"] += size - len(data)
        view = _view(data, parent=source, transform_id=transform_id, ordinal=ordinal, parent_span=parent_span)
        self._views[view.provenance.id] = view
        return view


def evaluate_required(prior: DecisionView, data: bytes, limits: Limits,
                      extract: Callable[[Inspection], InspectionStatus],
                      match: Callable[[tuple[ContentView, ...], Callable[..., None]], DecisionView]) -> DecisionView:
    """An earlier BLOCK or refusal is final. ALLOW requires completed extraction and matching."""
    if prior.outcome != "ALLOW":
        return prior
    try:
        inspection = Inspection(data, limits)
        status = extract(inspection)
        inspection.require_valid()
        if not isinstance(status, InspectionStatus):
            status = InspectionStatus.INCOMPLETE
        if status is not InspectionStatus.COMPLETE:
            return DecisionView(outcome="INDETERMINATE", reason=f"INSPECTION_{status}", qualifying_versions=[])
        decision = match(inspection.views, inspection.charge)
        inspection.require_valid()
        if not isinstance(decision, DecisionView):
            raise Indeterminate("INSPECTION_INCOMPLETE")
        inspection.charge(evidence=len(decision.qualifying_versions))
        return decision
    except Indeterminate as error:
        return DecisionView(outcome="INDETERMINATE", reason=error.code, qualifying_versions=[])
