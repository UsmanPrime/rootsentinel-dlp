"""Required inspection for rs-policy-v7. Keep derived content transient and scope registry lookups as before."""

from collections import defaultdict
import re
from time import monotonic

from . import canaries, enterprise_archives, enterprise_text, source_fingerprints, source_registry
from .content_views import InspectionStatus, Limits, evaluate_required
from .errors import Indeterminate
from .policy import RULE_SET_V3, evaluate_v3
from .rescan_eval import layer_view
from .rescan_match import LayerKeys, fetch_rows, layer_keys
from .schemas import ContentViewInfo, DecisionView, ProfileEvidence, ProfileMatch


LIMITS = Limits(derived_bytes=4 * 1024 * 1024, depth=4, objects=96, work=48 * 1024 * 1024, evidence=4096)
ROW_LIMIT = 2048
WALL_SECONDS = 4.0
# Every limit is shorter than the one around it: text recognition 5, parser container 6, supervisor 8, client 9, this
# inspection 10, then the 15 s a gateway scan may hold the registry lock and the 60 s of a worker's scan process.
DOCUMENT_WALL_SECONDS = 10.0
LOCKED_DOCUMENT_SECONDS = 5.0  # an inspection that runs while the tenant row is locked
REPAIRED_CANARY = re.compile(rb"RSC1-([A-Z2-7]{1,25})[ \n]([A-Z2-7]{1,25})(?![A-Z2-7])")
REPAIRED_PROFILE = "rs-canary-separator-v1"


class InspectionClock:
    """The time limit of one inspection. Waiting for the document parser is allowed for separately, up to ``total``."""

    def __init__(self, extractor=None, total=DOCUMENT_WALL_SECONDS):
        self.started, self.waited = monotonic(), 0.0
        self.total = max(total, WALL_SECONDS)
        self._extractor = extractor
        self.extractor = None if extractor is None else self

    def check(self):
        elapsed = monotonic() - self.started
        if elapsed - self.waited >= WALL_SECONDS or elapsed >= self.total:
            raise Indeterminate("INSPECTION_EXHAUSTED")

    def extract(self, kind, data):
        self.check()
        started = monotonic()
        within = getattr(self._extractor, "within", None)
        extractor = self._extractor if within is None else within(self.total - (started - self.started) - 1.0)
        try:
            return extractor.extract(kind, data)
        finally:
            self.waited += monotonic() - started


def _repaired_candidates(data, charge):
    charge(work=len(data))
    candidates = defaultdict(list)
    for match in REPAIRED_CANARY.finditer(data):
        # A more restrictive aggregate limit bounds memory and work before any lookups.
        charge(evidence=1)
        left, right = match.groups()
        if len(left) + len(right) == canaries.TOKEN_BODY:
            candidates[b"RSC1-" + left + right].append(match.span())
    return candidates


def _repaired_evidence(candidates, rows, size):
    matches = []
    for token, offsets in candidates.items():
        canary_id = rows.canary.get(canaries.token_hash(token))
        if canary_id is not None:
            matched = sum(end - start for start, end in offsets)
            matches.append(ProfileMatch(asset_id=canary_id, version_id=canary_id, matched_bytes=matched,
                                        matched_chunks=len(offsets), coverage={"numerator": matched, "denominator": size},
                                        intervals=offsets[:canaries.MAX_OFFSETS_SHOWN]))
    return ProfileEvidence(profile_id=REPAIRED_PROFILE, chunk_count=0,
                           matches=sorted(matches, key=lambda match: match.asset_id))


def _document_mode(data, filename):
    name = filename.casefold()
    if name.endswith(".pdf") or data.startswith(b"%PDF-"):
        return "pdf"
    if name.endswith(".docx"):
        return "docx"
    if name.endswith(".png") or data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "ocr-png"
    return None


def _extract(inspection, check_time, filename="", document_extractor=None, *, root=None,
             additional_transform=None, require_documents=False):
    root = root or inspection.root
    pending = [(root, frozenset())]
    while pending:
        view, ancestors = pending.pop()
        digest = view.provenance.sha256
        if digest in ancestors:
            continue
        check_time()
        inspection.charge(work=len(view.data))
        if document_extractor is not None or require_documents:
            document = _document_mode(view.data, filename if view is root else "")
            if document is not None:
                if document_extractor is None:
                    raise Indeterminate("DOCUMENT_UNAVAILABLE")
                from .document_worker import MAX_INPUT, MAX_TEXT, SEPARATOR

                if len(view.data) > MAX_INPUT:
                    raise Indeterminate("DOCUMENT_EXHAUSTED")
                signatures = {"pdf": b"%PDF-", "docx": b"PK\x03\x04", "ocr-png": b"\x89PNG\r\n\x1a\n"}
                if not view.data.startswith(signatures[document]):
                    raise Indeterminate("DOCUMENT_MALFORMED")
                extracted = []

                def body(_, view=view, document=document, extracted=extracted):
                    extracted.extend(document_extractor.extract(document, view.data).split(SEPARATOR, 1))
                    return extracted[0]

                child = inspection.derive(view, f"rs-document-{document}-v1", 0, MAX_TEXT, body, exact_size=False)
                if not child.data.strip():
                    raise Indeterminate("DOCUMENT_INCOMPLETE")
                if len(extracted) == 2 and extracted[1]:  # headers, notes, properties and other parts, in a view of their own
                    more = inspection.derive(view, f"rs-document-{document}-parts-v1", 0, len(extracted[1]), lambda _: extracted[1])
                    pending.append((more, ancestors | {digest}))
                pending.append((child, ancestors | {digest}))
                continue
        expected = enterprise_archives.declared_kind(filename) if view is root else None
        kind = enterprise_archives.archive_kind(view.data, expected)
        if view is root:
            if expected == "unsupported":
                raise Indeterminate("INSPECTION_UNSUPPORTED")
            if expected is not None and expected != kind:
                raise Indeterminate("INSPECTION_MALFORMED")
        if kind is not None:
            children = enterprise_archives.derive_archive(inspection, view, kind)
        else:
            child = enterprise_text.derive_text(inspection, view)
            children = () if child is None else (child,)
            if child is None and additional_transform is not None:
                children = additional_transform(inspection, view)
        pending.extend((child, ancestors | {digest}) for child in reversed(children))
    check_time()
    return InspectionStatus.COMPLETE


def _profile_evidence(s, views, revision, policy, charge, check_time):
    root = views[0]
    root_digest = root.provenance.sha256
    keys, repaired = {}, {}
    for view in views:
        check_time()
        digest = view.provenance.sha256
        if digest in repaired:
            continue
        repaired[digest] = _repaired_candidates(view.data, charge)
        if digest != root_digest:
            charge(work=4 * len(view.data))
            keys[digest] = layer_keys(view.data)
    if not keys and not any(repaired.values()):
        return {}, []
    # Use the existing batched, visitor-scoped lookups. Repaired keys are for hash lookup only.
    query = list(keys.values()) + [LayerKeys(0, None, (), (), candidates) for candidates in repaired.values() if candidates]
    charge(work=ROW_LIMIT * 4)
    rows = fetch_rows(s, query, row_limit=ROW_LIMIT)
    decisions = {}
    matches = {}
    v3 = policy.model_copy(update={"rule_set": RULE_SET_V3})
    for digest, candidates in repaired.items():
        check_time()
        if digest in keys:
            lookup = keys[digest]
            charge(work=ROW_LIMIT + len(lookup.fixed) + len(lookup.cdc))
            detection = layer_view(lookup, rows, revision, digest)
            decisions[digest] = evaluate_v3(detection, v3)
            evidence = [profile for profile in detection.profiles if profile.matches]
            size = lookup.size
        else:
            evidence = []
            size = len(root.data)
        repaired_profile = _repaired_evidence(candidates, rows, size)
        if repaired_profile.matches:
            decision = decisions.get(digest)
            decisions[digest] = DecisionView(outcome="BLOCK", reason="CANARY_TOKEN_MATCHED",
                                              qualifying_versions=decision.qualifying_versions if decision else [])
            evidence.append(repaired_profile)
        if evidence:
            matches[digest] = evidence

    evidence = []
    paths = {}
    for view in views:
        info = view.provenance
        parent_path = paths.get(info.parent_id, ())
        paths[info.id] = (*parent_path, info.id)
        if view is not root and info.sha256 == root_digest:
            continue
        for profile in matches.get(info.sha256, ()):
            charge(evidence=1 + sum(1 + len(match.intervals) for match in profile.matches))
            location = ContentViewInfo(id=info.id, path=paths[info.id], parent_id=info.parent_id,
                                       transform_id=info.transform_id, ordinal=info.ordinal,
                                       parent_span=info.parent_span, size=info.size, depth=info.depth)
            evidence.append(profile.model_copy(update={"view": location}))
    check_time()
    return decisions, evidence


def _source_evidence(s, views, filename, policy, charge, check_time):
    computed, paths, evidence = {}, {}, []
    required = filename.lower().endswith((".py", ".pyw"))
    parents = {view.provenance.parent_id for view in views} if required else set()
    required_digests = {view.provenance.sha256 for view in views if view.provenance.id not in parents} if required else set()
    for view in views:
        info = view.provenance
        paths[info.id] = (*paths.get(info.parent_id, ()), info.id)
        if info.sha256 not in computed:
            check_time()
            charge(work=len(view.data))
            if info.sha256 in required_digests or source_fingerprints.looks_like_python(view.data):
                charge(work=8 * len(view.data), objects=1)
                candidate = source_fingerprints.fingerprint(view.data)
                computed[info.sha256] = source_registry.match_view(s, candidate, len(view.data), charge)
            else:
                computed[info.sha256] = None
        entry = computed[info.sha256]
        if entry and entry.matches:
            charge(evidence=1 + sum(1 + len(match.intervals) for match in entry.matches))
            location = ContentViewInfo(id=info.id, path=paths[info.id], parent_id=info.parent_id,
                                       transform_id=info.transform_id, ordinal=info.ordinal,
                                       parent_span=info.parent_span, size=info.size, depth=info.depth)
            evidence.append(entry.model_copy(update={"view": location}))
    check_time()
    versions = sorted({match.version_id for item in evidence for match in item.matches}) if policy.block_enabled else []
    return evidence, versions


def evaluate(s, data, revision, policy, prior, *, source_enabled=False, filename="", document_extractor=None):
    clock = InspectionClock(document_extractor)
    check_time = clock.check
    evidence = []

    def match(views, charge):
        decisions, profiles = _profile_evidence(s, views, revision, policy, charge, check_time)
        refusal = next((d for d in decisions.values() if d.outcome == "INDETERMINATE"), None)
        if refusal is not None:
            return refusal
        evidence.extend(profiles)
        blocks = [d for d in decisions.values() if d.outcome == "BLOCK"]
        if not blocks:
            if source_enabled:
                source_evidence, versions = _source_evidence(s, views, filename, policy, charge, check_time)
                evidence.extend(source_evidence)
                if versions:
                    return DecisionView(outcome="BLOCK", reason="SOURCE_FINGERPRINT_MATCH", qualifying_versions=versions)
            return prior
        preferred = next((d for d in blocks if d.reason == "CANARY_TOKEN_MATCHED"), blocks[0])
        reason = preferred.reason if preferred.reason == "CANARY_TOKEN_MATCHED" else f"INSPECTION_{preferred.reason}"
        return DecisionView(outcome="BLOCK", reason=reason,
                            qualifying_versions=sorted({version for d in blocks for version in d.qualifying_versions}))

    decision = evaluate_required(prior, data, LIMITS,
                                 lambda inspection: _extract(inspection, check_time, filename, clock.extractor), match)
    return decision, evidence if decision.outcome != "INDETERMINATE" else []
