"""Python 3.12 grammar, token Winnowing and structural fingerprints. Source is never executed."""

import ast
from collections import deque
from dataclasses import dataclass
from hashlib import sha256
from html import unescape
from io import BytesIO, StringIO
import json
import re
import tokenize

from .errors import Indeterminate
from .profiles import merged


PROFILE_ID = "rs-python-source-v1"
MAX_BYTES = 128 * 1024
MAX_TOKENS = 16_384
MAX_AST_NODES = 16_384
K_GRAM = 12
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
    rb"(?m)^[ \t]++(?:return|raise|yield|await|pass|break|continue)\b", rb"\)[^\r\n:)]{0,80}:[ \t]{0,8}return\b",
    rb"(?m)^[ \t]*+[A-Za-z_][\w.]*+[ \t]{0,8}(?:[-+*/%|&^]|//|\*\*|>>|<<)?=[ \t]{0,8}[^\s=]", rb"(?m)^[ \t]*+@[A-Za-z_]"))
# Where a statement can start and which line continues it at the same indentation, in text that also has other lines.
_STATEMENT = re.compile(rb"@[A-Za-z_]|(?:async|def|class|if|for|while|with|try|import|from)\b|"
                        rb"[A-Za-z_][\w.]*+[ \t]*+(?:(?:[-+*/%|&^]|//|\*\*|>>|<<)?=(?!=)|\()")
_CONTINUED = re.compile(rb"(?:else|elif|except|finally)\b|[)\]}]")
_DEFINED = re.compile(rb"(?:async[ \t]+)?(?:def|class)\b")
_DEFINITION = re.compile(rb"(?:async[ \t]+)?def [A-Za-z_]\w*[ \t]*\(|class [A-Za-z_]\w*[ \t]*[:(]")
_INDENTATION = re.compile(rb"[ \t]*+")
_TAG = re.compile(rb"<[^<>\n]{1,200}>")
_TAGS = re.compile(rb"(?:<[^<>\n]{1,200}>)++")
MAX_PARSES = 1024
MAX_NESTED = 4  # how many times the inside of an unreadable statement is searched for readable ones
_FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)
_COMPLEX_SCOPE = (*_FUNCTION, ast.ClassDef, ast.Lambda, ast.Global, ast.Nonlocal, ast.comprehension,
                  ast.ExceptHandler, ast.Match, ast.Import, ast.ImportFrom)
_FIXED_NAMES = frozenset({"self", "cls", "_"})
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
    windows: int  # different token sequences in the candidate

    def qualifies(self, total_tokens: int) -> bool:
        """The share counts twice: of all tokens, and of the different sequences. Otherwise a few common sequences that repeat
        in ordinary source, such as assignments in constructors, would be enough."""
        return (self.distinct >= MIN_DISTINCT and self.matched_tokens >= MIN_TOKENS
                and self.matched_tokens * 100 >= total_tokens * MIN_COVERAGE_PERCENT
                and self.distinct * 100 >= self.windows * MIN_COVERAGE_PERCENT)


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


def _bound(tree):
    """The names that the source itself gives to something. Whoever hides a copy can change each of them everywhere.

    Returns the names of variables, of attributes and of parameters. ``result`` can be a variable here and at the same time an
    attribute of something from another module, and only the first of them can have another name in a copy."""
    names, attributes, parameters = set(), set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.arg):
            parameters.add(node.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
        elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Store):
            attributes.add(node.attr)
        elif isinstance(node, (*_FUNCTION, ast.ClassDef)):
            names.add(node.name)
            attributes.add(node.name)
            if isinstance(node, ast.ClassDef):
                attributes.update(target.id for item in node.body if isinstance(item, (ast.Assign, ast.AnnAssign))
                                  for target in (item.targets if isinstance(item, ast.Assign) else [item.target]) if isinstance(target, ast.Name))
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            names.add(node.name)
        elif isinstance(node, ast.alias):
            names.add(node.asname)
    names |= parameters
    return tuple({name for name in group if name and name not in _FIXED_NAMES and not (name.startswith("__") and name.endswith("__"))}
                 for group in (names, attributes, parameters))


def _structures(tree):
    structures = set()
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
        # The synthetic name cannot occur in Python.
        bindings_to_rename = [(node, "arg") for node in parameters]
        bindings_to_rename.extend((node, "id") for node in names)
        for node, attribute in bindings_to_rename:
            name = getattr(node, attribute)
            if name in aliases:
                setattr(node, attribute, f"<local:{aliases[name]}>")
        if len(body) >= MIN_TOKENS:
            structures.add(_digest("structure", ast.dump(function, annotate_fields=True, include_attributes=False)))
    return frozenset(structures)


def _tokens(text):
    """Counted before the text is parsed, because the tree of a file with very many tokens needs a lot of memory."""
    tokens = []
    for token in tokenize.generate_tokens(StringIO(text).readline):
        if token[0] not in _IGNORED:
            if len(tokens) == MAX_TOKENS:
                raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED")
            tokens.append(token)
    return tokens


def _literal(spelling):
    """A string by its value. A formatter changes the quotes."""
    try:
        return repr(ast.literal_eval(spelling))
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return spelling


def _token_spans(text, source_tokens, bound, offsets=None):
    """A name of ``bound`` is marked, and ``_gram`` replaces it. ``offsets`` gives the place of each line in the content when
    ``text`` has only some of its lines."""
    # tokenize columns are characters while AST columns are UTF-8 bytes. Per-character maps avoid quadratic
    # work on long lines and handle CRLF without remapping source offsets.
    starts, columns, offset = [], [], 0
    for number, line in enumerate(StringIO(text)):
        if offsets is not None:
            offset = offsets[number]
        starts.append(offset)
        positions = range(len(line) + 1) if line.isascii() else [0]
        for char in line if not line.isascii() else "":
            positions.append(positions[-1] + len(char.encode("utf-8")))
        columns.append(positions)
        offset += positions[-1]
    starts.append(offset)
    columns.append([0])

    def position(point):
        row, column = point
        offsets = columns[min(row - 1, len(columns) - 1)]
        return starts[min(row - 1, len(starts) - 1)] + offsets[min(column, len(offsets) - 1)]

    tokens, spans, digests = [], [], {}
    names, attributes, parameters = bound
    before = ""
    for index, (kind, spelling, start, end, _) in enumerate(source_tokens):
        after = source_tokens[index + 1][1] if index + 1 < len(source_tokens) else ""
        if spelling == "," and after in (")", "]", "}"):
            continue  # a formatter adds or removes it
        known = attributes if before == "." else parameters if before in ("(", ",") and after == "=" else names
        before = spelling
        if kind == tokenize.NAME and spelling in known:
            tokens.append((spelling,))
        else:
            value = kind, "" if kind in _LAYOUT else spelling
            if value not in digests:
                digests[value] = _digest("token", (kind, _literal(spelling)) if kind == tokenize.STRING else value)
            tokens.append(digests[value])
        spans.append((position(start), position(end)))
    return tokens, spans


def _gram(tokens):
    """A bound name counts only by the place where the same sequence has it first, so other names give the same digest."""
    places = {}
    parts = [str(places.setdefault(token, len(places))) if type(token) is tuple else token for token in tokens]
    return sha256(f"{PROFILE_ID}:gram:{','.join(parts)}".encode("ascii")).hexdigest()


def _windows(tokens, spans):
    # Rightmost minimum within each window, with one output for each selected position.
    candidates, selected = deque(), []
    count = len(tokens) - K_GRAM + 1
    width = min(WINDOW, count)
    for index in range(count):
        digest = _gram(tokens[index:index + K_GRAM])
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
    return _fingerprint(data)


def _fingerprint(data, offsets=None):
    try:
        text = data.decode("utf-8", errors="strict")
        # No alternate source encodings or executable compilation. Parse and tokenize the same text.
        if tokenize.detect_encoding(BytesIO(data).readline)[0] != "utf-8":
            raise Indeterminate("SOURCE_LANGUAGE_UNSUPPORTED")
        source_tokens = _tokens(text)
        tree = ast.parse(text, feature_version=(3, 12))
        if sum(1 for _ in ast.walk(tree)) > MAX_AST_NODES:
            raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED")
        tokens, spans = _token_spans(text, source_tokens, _bound(tree), offsets)
        structures = _structures(tree)
    except (SyntaxError, UnicodeError, tokenize.TokenError, ValueError):
        raise Indeterminate("SOURCE_INSPECTION_MALFORMED") from None
    except (RecursionError, MemoryError):  # the parser reports source that is nested too deeply as a memory error
        raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED") from None
    return Fingerprint(len(tokens), _windows(tokens, spans), structures)


class _Statement:
    """One statement with its indented lines. ``lines`` holds the place and the content of each without the indentation."""

    def __init__(self, indentation, first):
        self.indentation, self.lines, self.size = indentation, [], 0
        first = _TAG.sub(b"", first)
        self.decorated, self.definition = first.startswith(b"@"), _DEFINITION.match(first) is not None

    def add(self, offset, line):
        cut = min(self.indentation, len(line) - len(line.lstrip(b" \t")))
        self.lines.append((offset + cut, line[cut:].rstrip(b"\n") + b"\n"))
        self.size += len(line) - cut + 1

    def count(self):
        return sum(bool(line.strip()) for _, line in self.lines)

    def shown(self):
        """The statement as a web page shows it. Places in it are those of the page, less the markup before them in the line."""
        copy = _Statement(self.indentation, self.lines[0][1])
        copy.lines = [(offset, unescape(_TAG.sub(b"", line).decode("utf-8", errors="replace")).replace("\n", " ").encode() + b"\n")
                      for offset, line in self.lines]
        return copy


def _statements(lines):
    """Everything in lines of text that starts like a Python statement. A line comes with its place in the content."""
    found, current = [], None
    for offset, line in lines:
        width, skipped = _INDENTATION.match(line).end(), 0
        if line.strip():
            if current is not None and width <= current.indentation:
                if width == current.indentation and current.decorated and _STATEMENT.match(line, width):
                    current.decorated = line.startswith(b"@", width)
                    current.definition |= _DEFINED.match(line, width) is not None
                elif width < current.indentation or not _CONTINUED.match(line, width):
                    current = None
            if current is None:
                markup = _TAGS.match(line, width)
                start = markup.end() if markup else width
                if _STATEMENT.match(line, start):
                    current = _Statement(width, line[start:])
                    found.append(current)
                    if markup:
                        line, skipped = b" " * width + line[start:], start - width
        if current is not None:
            current.add(offset + skipped, line)
    return found


def _parses(statements):
    try:
        text = b"".join(line for item in statements for _, line in item.lines).decode("utf-8")
        _tokens(text)
        ast.parse(text, feature_version=(3, 12))
    except (SyntaxError, UnicodeError, tokenize.TokenError, ValueError):
        return False
    except (RecursionError, MemoryError):
        raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED") from None
    return True


def fingerprint_text(data: bytes) -> Fingerprint | None:
    """The source in a text that is not declared as source, such as a manual with examples. None when it has none.

    A text that is not Python as a whole is no reason to hold it. The statements that can be read are compared as if they
    stood in a file of their own. The text is held when at least half of its lines belong to definitions that cannot be read."""
    if len(data) <= MAX_BYTES:
        try:
            return _fingerprint(data)
        except Indeterminate as error:
            if error.code == "SOURCE_LANGUAGE_UNSUPPORTED":
                raise
    lines, offset = [], 0
    for line in data.split(b"\n"):
        lines.append((offset, line))
        offset += len(line) + 1
    statements = _statements(lines)
    if sum(item.size for item in statements) > MAX_BYTES:
        raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED")
    # A group of statements, how often it was looked for inside another one, and whether its lines count as unreadable.
    readable, unreadable, parses, pending = [], 0, 0, [(statements, 0, False)] if statements else []
    while pending:
        group, nested, counted = pending.pop()
        parses += 1
        if parses > MAX_PARSES:
            raise Indeterminate("SOURCE_INSPECTION_EXHAUSTED")
        if _parses(group):
            readable.extend(group)
            if counted:
                unreadable -= sum(item.count() for item in group)
        elif len(group) > 1:
            middle = len(group) // 2
            pending += [(group[middle:], nested, counted), (group[:middle], nested, counted)]
        elif group[0].definition or counted or len(group[0].lines) > 1:
            shown = group[0].shown()
            if _parses([shown]):
                readable.append(shown)
                unreadable -= shown.count() if counted else 0
                continue
            if group[0].definition and not counted:
                unreadable += shown.count()
                counted = True
            inside = _statements(group[0].lines[1:]) if nested < MAX_NESTED else []
            if inside:
                pending.append((inside, nested + 1, counted))
    if unreadable and unreadable * 2 >= sum(bool(line.strip()) for _, line in lines):
        raise Indeterminate("SOURCE_INSPECTION_MALFORMED")
    kept = sorted(entry for item in readable for entry in item.lines)
    return _fingerprint(b"".join(line for _, line in kept), [offset for offset, _ in kept]) if kept else None


def match(candidate: Fingerprint, digests: set[str], structures: set[str]) -> SourceMatch:
    hits = [window for window in candidate.windows if window.digest in digests]
    token_ranges = merged((item.token_start, item.token_start + K_GRAM) for item in hits)
    return SourceMatch(len({item.digest for item in hits}), sum(end - start for start, end in token_ranges),
                       len(candidate.structures & structures),
                       tuple(merged((item.byte_start, item.byte_end) for item in hits)),
                       len({item.digest for item in candidate.windows}))
