"""Python 3.12 grammar, token Winnowing and structural fingerprints. Source is never executed."""

import ast
from collections import deque
from dataclasses import dataclass
from hashlib import sha256
from io import BytesIO, StringIO
import json
import re
import tokenize

from .errors import Indeterminate
from .profiles import merged


PROFILE_ID = "rs-python-source-v1"
MAX_BYTES = 64 * 1024
MAX_TOKENS = 4096
MAX_AST_NODES = 4096
K_GRAM = 8
WINDOW = 5
MIN_DISTINCT = 6
MIN_TOKENS = 32
MIN_COVERAGE_PERCENT = 45
_PYTHON_SIGNAL = re.compile(rb"(?m)^(?:(?:async )?def [A-Za-z_]\w*\s*\(|class [A-Za-z_]\w*\s*[:(]|"
                            rb"from [A-Za-z_.][A-Za-z0-9_.]*[ \t]+import[ \t]+[A-Za-z_(])")
# One of the lines above also occurs in ordinary words, so a second kind of line has to be present.
_PYTHON_LINES = tuple(re.compile(pattern) for pattern in (
    rb"(?m)^(?:async )?def [A-Za-z_]\w*[ \t]*\(", rb"(?m)^class [A-Za-z_]\w*[ \t]*[:(]",
    rb"(?m)^from [A-Za-z_.][A-Za-z0-9_.]*[ \t]+import[ \t]+[A-Za-z_(]", rb"(?m)^import [A-Za-z_][\w.]*(?:[ \t]*,|[ \t]+as [A-Za-z_]|[ \t]*\r?$)",
    rb"(?m)^[ \t]*+(?:async )?(?:def|if|elif|for|while|with|try|else|except|finally)\b[^\r\n]{0,400}:[ \t]{0,8}\r?$",
    rb"(?m)^[ \t]++(?:return|raise|yield|await|pass|break|continue)\b", rb"(?m)^[^\r\n]{0,400}?\)[^\r\n:]{0,80}:[ \t]{0,8}return\b",
    rb"(?m)^[ \t]*+[A-Za-z_][\w.]*+[ \t]{0,8}(?:[-+*/%|&^]|//|\*\*|>>|<<)?=[ \t]{0,8}[^\s=]", rb"(?m)^[ \t]*+@[A-Za-z_]"))
_FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPLEX_SCOPE = (*_FUNCTION, ast.ClassDef, ast.Lambda, ast.Global, ast.Nonlocal, ast.comprehension,
                  ast.ExceptHandler, ast.Match, ast.Import, ast.ImportFrom)
_IGNORED = {tokenize.NL, tokenize.COMMENT, tokenize.ENDMARKER}
_LAYOUT = {tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT}


@dataclass(frozen=True)
class TokenWindow:
    digest: str
    token_start: int
    byte_start: int
    byte_end: int


@dataclass(frozen=True)
class Fingerprint:
    tokens: int
    windows: tuple[TokenWindow, ...]
    structures: frozenset[str]


@dataclass(frozen=True)
class SourceMatch:
    distinct: int
    matched_tokens: int
    structural_matches: int
    intervals: tuple[tuple[int, int], ...]

    def qualifies(self, total_tokens: int) -> bool:
        return (self.distinct >= MIN_DISTINCT and self.matched_tokens >= MIN_TOKENS
                and self.matched_tokens * 100 >= total_tokens * MIN_COVERAGE_PERCENT)


def looks_like_python(data: bytes) -> bool:
    if _PYTHON_SIGNAL.search(data) is None:
        return False
    found = 0
    for line in _PYTHON_LINES:
        found += line.search(data) is not None
        if found == 2:
            return True
    return False


def _digest(domain: str, value) -> str:
    body = json.dumps([PROFILE_ID, domain, value], ensure_ascii=True, separators=(",", ":"))
    return sha256(body.encode("ascii")).hexdigest()


def _normalization(tree):
    renames, structures = {}, set()
    for function in (item for item in tree.body if isinstance(item, _FUNCTION)):
        body = [node for statement in function.body for node in ast.walk(statement)]
        if any(isinstance(node, _COMPLEX_SCOPE) for node in body):
            continue
        args = function.args
        parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        parameters.extend(node for node in (args.vararg, args.kwarg) if node is not None)
        names = [node for node in body if isinstance(node, ast.Name)]
        bindings = [node.arg for node in parameters] + [node.id for node in names if isinstance(node.ctx, ast.Store)]
        aliases = {name: ordinal for ordinal, name in enumerate(dict.fromkeys(bindings))}
        # The token stream gets typed alias markers. Tree aliases use a synthetic name that cannot occur in Python.
        bindings_to_rename = [(node, "arg") for node in parameters]
        bindings_to_rename.extend((node, "id") for node in names)
        for node, attribute in bindings_to_rename:
            name = getattr(node, attribute)
            if name in aliases:
                value = aliases[name]
                renames[node.lineno, node.col_offset] = value
                setattr(node, attribute, f"<local:{value}>")
        if len(body) >= MIN_TOKENS:
            structures.add(_digest("structure", ast.dump(function, annotate_fields=True, include_attributes=False)))
    return renames, frozenset(structures)


def _token_spans(text, aliases):
    # tokenize columns are characters while AST columns are UTF-8 bytes. Per-character maps avoid quadratic
    # work on long lines and handle CRLF without remapping source offsets.
    starts, columns, offset = [], [], 0
    for line in StringIO(text):
        starts.append(offset)
        positions = [0]
        for char in line:
            positions.append(positions[-1] + len(char.encode("utf-8")))
        columns.append(positions)
        offset += positions[-1]
    starts.append(offset)
    columns.append([0])

    def position(point):
        row, column = point
        offsets = columns[min(row - 1, len(columns) - 1)]
        return starts[min(row - 1, len(starts) - 1)] + offsets[min(column, len(offsets) - 1)]

    tokens, spans = [], []
    for token in tokenize.generate_tokens(StringIO(text).readline):
        kind, spelling, start, end, _ = token
        if kind in _IGNORED:
            continue
        if len(tokens) == MAX_TOKENS:
            raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED")
        alias = aliases.get((start[0], position(start) - starts[start[0] - 1])) if kind == tokenize.NAME else None
        value = ["local", alias] if alias is not None else [kind, "" if kind in _LAYOUT else spelling]
        tokens.append(_digest("token", value))
        spans.append((position(start), position(end)))
    return tokens, spans


def _windows(tokens, spans):
    # Rightmost minimum within each window, with one output for each selected position.
    candidates, selected = deque(), []
    count = len(tokens) - K_GRAM + 1
    width = min(WINDOW, count)
    for index in range(count):
        digest = _digest("gram", tokens[index:index + K_GRAM])
        while candidates and candidates[-1][0] >= digest:
            candidates.pop()
        candidates.append((digest, index))
        if candidates[0][1] <= index - width:
            candidates.popleft()
        if index + 1 >= width:
            selected_digest, start = candidates[0]
            if not selected or selected[-1].token_start != start:
                selected.append(TokenWindow(selected_digest, start, spans[start][0], spans[start + K_GRAM - 1][1]))
    return tuple(selected)


def fingerprint(data: bytes, *, language="python") -> Fingerprint:
    if language != "python":
        raise Indeterminate("SOURCE_LANGUAGE_UNSUPPORTED")
    if len(data) > MAX_BYTES:
        raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED")
    try:
        text = data.decode("utf-8", errors="strict")
        # No alternate source encodings or executable compilation. Parse and tokenize the same text.
        if tokenize.detect_encoding(BytesIO(data).readline)[0] != "utf-8":
            raise Indeterminate("SOURCE_LANGUAGE_UNSUPPORTED")
        tree = ast.parse(text, feature_version=(3, 12))
        if sum(1 for _ in ast.walk(tree)) > MAX_AST_NODES:
            raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED")
        aliases, structures = _normalization(tree)
        tokens, spans = _token_spans(text, aliases)
    except (SyntaxError, UnicodeError, tokenize.TokenError, ValueError):
        raise Indeterminate("SOURCE_INSPECTION_MALFORMED") from None
    except (RecursionError, MemoryError):  # the parser reports source that is nested too deeply as a memory error
        raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED") from None
    return Fingerprint(len(tokens), _windows(tokens, spans), structures)


def match(candidate: Fingerprint, digests: set[str], structures: set[str]) -> SourceMatch:
    hits = [window for window in candidate.windows if window.digest in digests]
    token_ranges = merged((item.token_start, item.token_start + K_GRAM) for item in hits)
    return SourceMatch(len({item.digest for item in hits}), sum(end - start for start, end in token_ranges),
                       len(candidate.structures & structures),
                       tuple(merged((item.byte_start, item.byte_end) for item in hits)))
