"""Required inspection for rs-policy-v7. Keep derived content transient and scope registry lookups as before."""

from collections import defaultdict
from time import monotonic

from . import canaries, enterprise_archives, enterprise_text, source_fingerprints, source_registry, split_canaries, winnowing, winnowing_match
from .content_views import InspectionStatus, Limits, evaluate_required
from .document_text import printed_forms
from .enterprise_encoded import RUN_TRANSFORMS, TRANSFORM as BASE64_VIEW, EncodedContent, is_opaque_picture
from .errors import Indeterminate
from .policy import MIN_WINNOWING_DIGESTS, RULE_SET_V3, evaluate_v3
from .rescan_eval import layer_view
from .rescan_match import LayerKeys, fetch_rows, layer_keys, registered_lengths
from .schemas import ContentViewInfo, DecisionView, ProfileEvidence, ProfileMatch


LIMITS = Limits(derived_bytes=4 * 1024 * 1024, depth=4, objects=96, work=48 * 1024 * 1024, evidence=4096)
ROW_LIMIT = 2048
WALL_SECONDS = 4.0
# Every limit is shorter than the one around it: text recognition 5, parser container 6, supervisor 8, client 9, this
# inspection 10, then the 15 s a gateway scan may hold the registry lock and the 60 s of a worker's scan process.
DOCUMENT_WALL_SECONDS = 10.0
LOCKED_DOCUMENT_SECONDS = 5.0  # a message that waits for its delivery and holds a delivery slot
_INSIDE_TEXT = {BASE64_VIEW, *RUN_TRANSFORMS.values()}
_WHOLE = ("hex-v1", "base32-v1")
REPAIRED_PROFILE = "rs-canary-separator-v1"
PICTURES_PROFILE = "rs-uninspected-pictures-v1"
_DOCUMENT = "rs-document-"  # the transforms of text that the document reader returned
_PICTURE = "rs-document-ocr-"
# Recognized text has wrong letters, and each of them breaks the fingerprints around it. So one block of 1,024 bytes is enough
# there. The number of different fingerprints stays the same.
PICTURE_BYTES = 1024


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
    for token, span in split_canaries.find(data):
        # A more restrictive aggregate limit bounds memory and work before any lookups.
        charge(evidence=1)
        candidates[token].append(span)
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


def _printed(inspection, view, text):
    """Add the forms that the text of a PDF or a picture can have had before printing. Returns the one with the lines as
    printed, which is searched for encoded values in place of the reader's text."""
    inspection.charge(work=8 * len(text.data))
    try:
        forms = printed_forms(text.data)
    except UnicodeError:
        raise Indeterminate("DOCUMENT_INCOMPLETE") from None
    # A form that only has a line break more at its end says nothing new.
    views = [text if form in (text.data, text.data + b"\n") else
             inspection.derive(view, text.provenance.transform_id.replace("-v1", f"-{name}-v1"), 0, len(form), lambda _, form=form: form)
             for name, form in forms]
    return views[0]


def _extract(inspection, check_time, filename="", document_extractor=None, *, root=None,
             additional_transform=None, encoded_values=None, require_documents=False):
    root = root or inspection.root
    pending = [(root, frozenset())]
    while pending:
        view, ancestors = pending.pop()
        digest = view.provenance.sha256
        if digest in ancestors:
            continue
        check_time()
        inspection.charge(work=len(view.data))
        document = _document_mode(view.data, filename if view is root else "")
        if document == "ocr-png" and document_extractor is None and not require_documents:
            raise Indeterminate("INSPECTION_UNSUPPORTED")  # its text would pass unseen
        if document_extractor is not None or require_documents:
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
                text = child
                if document != "docx":
                    text = _printed(inspection, view, child)
                pending.append((text, ancestors | {digest}))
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
            # Content that only gets other line breaks or another character set is searched in its next form.
            if encoded_values is not None and (child is None or child.provenance.transform_id.endswith(_WHOLE)):
                children = (*children, *encoded_values(inspection, view, child))
        pending.extend((child, ancestors | {digest}) for child in reversed(children))
    check_time()
    return InspectionStatus.COMPLETE


def _profile_evidence(s, views, pieces, revision, policy, charge, check_time):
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
    lengths = registered_lengths(s) if pieces else None
    located = {}
    for number, (digest, piece) in enumerate(pieces.items()):
        if number % 128 == 0:
            check_time()
        if digest in repaired:
            continue
        candidates = _repaired_candidates(piece.data, charge) if split_canaries.holds_marker(piece.data) else {}
        lookup = layer_keys(piece.data, lengths)
        if lookup.live or candidates:
            repaired[digest], keys[digest], located[digest] = candidates, lookup, piece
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
            evidence.append(profile.model_copy(update={"view": _location(info, paths)}))
    for digest, piece in located.items():
        for profile in matches.get(digest, ()):
            charge(evidence=1 + sum(1 + len(match.intervals) for match in profile.matches))
            evidence.append(profile.model_copy(update={"view": _piece_location(piece, paths)}))
    check_time()
    return decisions, evidence


def _piece_location(piece, paths):
    info, chain = piece.view.provenance, []
    while piece is not None:
        chain.append(piece.view.provenance.id)
        above = paths.get(piece.parent.view.provenance.id)
        piece = piece.parent if above is None else None
    return ContentViewInfo(id=info.id, path=(*above, *reversed(chain)), parent_id=info.parent_id, transform_id=info.transform_id,
                           ordinal=info.ordinal, parent_span=info.parent_span, size=info.size, depth=info.depth)


def covered_bytes_needed(transform_id, threshold):
    return min(threshold, PICTURE_BYTES) if (transform_id or "").startswith(_PICTURE) else threshold


def _document_evidence(s, views, policy, charge, check_time):
    """Winnowing on the text of documents. Printing and text recognition change blanks and line breaks, so the blocks of the
    other profiles seldom survive. The rs-policy-v5 step has seen only the file itself."""
    if not policy.block_enabled or policy.winnowing_threshold is None:
        return [], []
    budget, prints, paths = winnowing.Budget(), {}, {}
    for view in views:
        info = view.provenance
        paths[info.id] = (*paths.get(info.parent_id, ()), info.id)
        if info.transform_id is not None and info.transform_id.startswith(_DOCUMENT) and info.sha256 not in prints:
            check_time()
            charge(work=4 * len(view.data))
            prints[info.sha256] = info, winnowing.fingerprint(view.data, budget)
    if not budget.keys:
        return [], []
    rows = winnowing_match.candidates(s, budget.keys)
    charge(work=sum(map(len, rows.values())))
    expansion, evidence, versions = winnowing_match.Expansion(winnowing.MAX_SPANS), [], set()
    for info, fingerprints in prints.values():
        check_time()
        profile, _ = winnowing_match.evidence(fingerprints, rows, expansion)
        needed = covered_bytes_needed(info.transform_id, policy.winnowing_threshold)
        matches = [match for match in profile.matches if match.matched_bytes >= needed
                   and match.distinct_fingerprints >= MIN_WINNOWING_DIGESTS]
        if matches:
            charge(evidence=1 + sum(1 + len(match.intervals) for match in matches))
            versions.update(match.version_id for match in matches)
            evidence.append(profile.model_copy(update={"matches": matches, "view": _location(info, paths)}))
    return evidence, sorted(versions)


def _location(info, paths):
    return ContentViewInfo(id=info.id, path=paths[info.id], parent_id=info.parent_id, transform_id=info.transform_id, ordinal=info.ordinal,
                           parent_span=info.parent_span, size=info.size, depth=info.depth)


def _source_evidence(s, views, filename, policy, charge, check_time):
    computed, paths, evidence = {}, {}, []
    required = filename.lower().endswith((".py", ".pyw"))
    required_digests = set()
    if required:
        # The file itself has to be readable source. A value encoded inside it does not.
        inside = set()
        for view in views:
            if view.provenance.transform_id in _INSIDE_TEXT or view.provenance.parent_id in inside:
                inside.add(view.provenance.id)
        own = [view.provenance for view in views if view.provenance.id not in inside]
        parents = {info.parent_id for info in own}
        required_digests = {info.sha256 for info in own if info.id not in parents}
    for view in views:
        info = view.provenance
        paths[info.id] = (*paths.get(info.parent_id, ()), info.id)
        if info.sha256 not in computed:
            check_time()
            charge(work=len(view.data))
            computed[info.sha256] = candidate = None
            if info.sha256 in required_digests or source_fingerprints.looks_like_python(view.data):
                charge(work=8 * len(view.data), objects=1)
                compare = source_fingerprints.fingerprint if info.sha256 in required_digests else source_fingerprints.fingerprint_text
                candidate = compare(view.data)
            if candidate is not None:
                computed[info.sha256] = source_registry.match_view(s, candidate, len(view.data), charge)
        entry = computed[info.sha256]
        if entry and entry.matches:
            charge(evidence=1 + sum(1 + len(match.intervals) for match in entry.matches))
            evidence.append(entry.model_copy(update={"view": _location(info, paths)}))
    check_time()
    versions = sorted({match.version_id for item in evidence for match in item.matches}) if policy.block_enabled else []
    return evidence, versions


def wanted_text(source_enabled):
    """Which decoded text needs a view of its own although nothing in it can be opened: source that will be compared."""
    return source_fingerprints.looks_like_python if source_enabled else lambda data: False


def evaluate(s, data, revision, policy, prior, *, source_enabled=False, filename="", document_extractor=None, earlier=None):
    """``earlier`` is what ``enterprise_encoded.reusable`` kept of the rs-policy-v4 step. Without it that step is repeated."""
    clock = InspectionClock(document_extractor)
    check_time = clock.check
    evidence = []
    encoded = EncodedContent(check_time, wanted_text(source_enabled), earlier)

    def extract(inspection):
        status = _extract(inspection, check_time, filename, clock.extractor, additional_transform=encoded,
                          encoded_values=encoded.values)
        for view in encoded.reopen(inspection):
            status = _extract(inspection, check_time, "", clock.extractor, root=view, additional_transform=encoded,
                              encoded_values=encoded.values)
        return status

    def match(views, charge):
        pictures = encoded.pictures | {view.provenance.sha256 for view in views if is_opaque_picture(view.data)}
        if pictures:
            charge(evidence=1)
            evidence.append(ProfileEvidence(profile_id=PICTURES_PROFILE, chunk_count=0, matches=[],
                                            uninspected_images=len(pictures)))
        decisions, profiles = _profile_evidence(s, views, encoded.pieces, revision, policy, charge, check_time)
        refusal = next((d for d in decisions.values() if d.outcome == "INDETERMINATE"), None)
        if refusal is not None:
            return refusal
        evidence.extend(profiles)
        blocks = [d for d in decisions.values() if d.outcome == "BLOCK"]
        if not blocks:
            printed, versions = _document_evidence(s, views, policy, charge, check_time)
            evidence.extend(printed)
            if versions:
                return DecisionView(outcome="BLOCK", reason="INSPECTION_WINNOWING_THRESHOLD_MET", qualifying_versions=versions)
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

    decision = evaluate_required(prior, data, LIMITS, extract, match)
    return decision, evidence if decision.outcome != "INDETERMINATE" else []
