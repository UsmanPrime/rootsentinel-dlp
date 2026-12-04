"""Bounded views for rs-policy-v6. Registry and uploaded bytes stay raw."""

from base64 import b32decode
from binascii import unhexlify
from codecs import BOM_UTF16_BE, BOM_UTF16_LE
import re

from . import zip_inspect
from .errors import Indeterminate
from .policy import RULE_SET_V3, evaluate_v3
from .rescan_eval import layer_view
from .rescan_match import fetch_rows, layer_keys
from .schemas import DecisionView, TransformInfo, TransformStep
from .settings import MAX_UPLOAD_BYTES

MAX_TRANSFORM_BYTES = 2 * 1024 * 1024
LOOKUP_ROWS_PER_KIND = 25_000
MAX_EVIDENCE_ITEMS = 25_000
MIN_DECODED_BYTES = 24

BOMS = {BOM_UTF16_LE: "utf16-le", BOM_UTF16_BE: "utf16-be"}
HEX = re.compile(rb"(?:[0-9a-f]+|[0-9A-F]+)")
BASE32 = re.compile(rb"[A-Z2-7]+")
BASE32_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
# Unused low bits in the final symbol, indexed by the required padding length.
BASE32_PAD_BITS = {0: 0, 1: 3, 3: 1, 4: 4, 6: 2}


def base32_size(data: bytes) -> int:
    if len(data) % 8 or len(data) * 5 // 8 < MIN_DECODED_BYTES:
        return 0
    body = data.rstrip(b"=")
    padding = len(data) - len(body)
    unused = BASE32_PAD_BITS.get(padding)
    if unused is None or BASE32.fullmatch(body) is None:
        return 0
    if BASE32_ALPHABET.index(body[-1]) & ((1 << unused) - 1):
        return 0
    size = len(body) * 5 // 8
    return size if size >= MIN_DECODED_BYTES else 0


def candidates(data: bytes) -> list[tuple[tuple[TransformStep, ...], bytes]]:
    step = BOMS.get(data[:2])
    if step is None and b"\r\n" not in data:
        hex_size = (len(data) // 2 if len(data) >= 2 * MIN_DECODED_BYTES
                    and len(data) % 2 == 0 and HEX.fullmatch(data) else 0)
        b32_size = base32_size(data)
        if bool(hex_size) == bool(b32_size):
            return []  # No supported encoding, or two canonical interpretations.
        if len(data) > MAX_UPLOAD_BYTES or max(hex_size, b32_size) > MAX_TRANSFORM_BYTES:
            raise Indeterminate("DECODING_LIMIT")
        return [(("hex",), unhexlify(data))] if hex_size else [(("base32",), b32decode(data))]
    if len(data) > MAX_UPLOAD_BYTES:
        raise Indeterminate("NORMALIZATION_LIMIT")

    views = []
    used = 0
    if step is not None:
        codec = "utf-16-le" if step == "utf16-le" else "utf-16-be"
        try:
            data = data[2:].decode(codec, errors="strict").encode("utf-8")
        except UnicodeDecodeError:
            raise Indeterminate("NORMALIZATION_INVALID_TEXT") from None
        used = len(data)
        if used > MAX_TRANSFORM_BYTES:
            raise Indeterminate("NORMALIZATION_LIMIT")
        views.append(((step,), data))
    else:
        try:
            data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return []  # CRLF is a text transform, and this input has no supported text encoding.

    if b"\r\n" in data:
        size = len(data) - data.count(b"\r\n")
        if used + size > MAX_TRANSFORM_BYTES:
            raise Indeterminate("NORMALIZATION_LIMIT")
        steps = (step, "crlf-to-lf") if step else ("crlf-to-lf",)
        views.append((steps, data.replace(b"\r\n", b"\n")))
    return views


def evaluate_views(s, prepared, revision, policy, prior, prefix, rows_left, items_left):
    if not prepared:
        return prior, [], 0, 0
    rows = fetch_rows(s, [lookup for _, lookup in prepared], row_limit=rows_left)
    row_cost = max(len(rows.canary), *(sum(map(len, groups.values())) for groups in (rows.exact, rows.fixed, rows.cdc)))
    view_policy = policy.model_copy(update={"rule_set": RULE_SET_V3})
    evidence, blocks = [], []
    items = 0
    for info, lookup in prepared:
        view = layer_view(lookup, rows, revision, lookup.sha256)
        decision = evaluate_v3(view, view_policy)
        if decision.outcome == "BLOCK":
            blocks.append(decision)
        elif decision.outcome != "ALLOW":
            raise Indeterminate(decision.reason)
        items += sum(1 + len(match.intervals) for profile in view.profiles for match in profile.matches)
        if items > items_left:
            raise Indeterminate("EVIDENCE_LIMIT")
        evidence.extend(profile.model_copy(update={"transform": info}) for profile in view.profiles if profile.matches)

    if not blocks:
        return prior, evidence, row_cost, items
    winner = next((item for item in blocks if item.reason == "CANARY_TOKEN_MATCHED"), blocks[0])
    reason = winner.reason if winner.reason == "CANARY_TOKEN_MATCHED" else prefix + winner.reason
    versions = sorted({version for item in blocks for version in item.qualifying_versions})
    return DecisionView(outcome="BLOCK", reason=reason, qualifying_versions=versions), evidence, row_cost, items


def evaluate(s, data, revision, policy, prior):
    """Preserve earlier decisions and share v6 limits across applicable views."""
    limit_reason, prefix = "NORMALIZATION_LIMIT", "NORMALIZED_"
    try:
        views = candidates(data)
        if views and views[0][0][0] in {"hex", "base32"}:
            limit_reason, prefix = "DECODING_LIMIT", "DECODED_"
        prepared = [(TransformInfo(steps=steps, transformed_size=len(payload)), layer_keys(payload))
                    for steps, payload in views]
        decision, evidence, rows_used, items_used = evaluate_views(
            s, prepared, revision, policy, prior, prefix, LOOKUP_ROWS_PER_KIND, MAX_EVIDENCE_ITEMS)
        if decision.outcome != "ALLOW" or not zip_inspect.recognized(data):
            return decision, evidence

        limit_reason = "ZIP_LIMIT"
        bytes_left = MAX_TRANSFORM_BYTES - sum(info.transformed_size for info, _ in prepared)
        del views, prepared
        entries = [
            (TransformInfo(steps=("zip",), transformed_size=len(payload), member_index=index), layer_keys(payload))
            for index, payload in zip_inspect.entries(data, bytes_left)
        ]
        decision, archive_evidence, _, _ = evaluate_views(
            s, entries, revision, policy, prior, "ZIP_", LOOKUP_ROWS_PER_KIND - rows_used,
            MAX_EVIDENCE_ITEMS - items_used)
        return decision, [*evidence, *archive_evidence]
    except Indeterminate as error:
        reason = limit_reason if error.code == "EVIDENCE_LIMIT" else error.code
        return DecisionView(outcome="INDETERMINATE", reason=reason, qualifying_versions=[]), []

