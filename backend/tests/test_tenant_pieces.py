"""Structured inspection: one protected file in several Base64 values, Python modules of any shape, and Python in other text."""
from base64 import b64encode
from hashlib import sha256
import textwrap
from uuid import uuid4

import pytest

from app import source_fingerprints, tenant_inspection
from app.crypto.cdc import cdc_chunks
from app.enterprise_jobs import Organization, TenantAsset
from app.tenant_indicators import TenantIndicator
from app.winnowing_match import for_registry

from .printed_note import NOTE
from .test_enterprise_transforms import enterprise_client, policy  # noqa: F401
from .test_gateway import submit
from .test_profiles import add
from .test_short_encodings import archived
from .test_source_fingerprints import ORIGINAL, RENAMED, index

LONG = "".join(f"Synthetic calibration entry {n} compares cylinder {n * 7919 % 997} with cylinder {n * 104729 % 991}.\n"
               for n in range(400)).encode()
OTHER = "".join(f"Synthetic public entry {n} lists shelf {n * 7907 % 997} and shelf {n * 104723 % 991}.\n" for n in range(400)).encode()
CLASSES = b'''"""A synthetic module without a function of its own."""
from collections import OrderedDict


class Shelf:
    limit = 40

    def __init__(self, label, places):
        self.label = label
        self.places = [None for _ in range(places)]
        self.history = OrderedDict()

    def store(self, crate, *, when):
        for position, content in enumerate(self.places):
            if content is None and crate.weight < self.limit:
                self.places[position] = crate
                self.history[when] = (position, crate.weight * 3 + 11)
                return position
        raise LookupError(f"no room for {crate!r} on {self.label}")

    def report(self):
        total = sum(crate.weight for crate in self.places if crate is not None)
        return {"label": self.label, "total": total, "free": self.places.count(None), "moves": len(self.history)}
'''


@pytest.fixture
def registry(system):
    """A tenant with one protected file for each kind of indicator that is asked for."""
    db, tenant = system[1], str(uuid4())
    with db.transaction() as s:
        s.add(Organization(id=tenant, name="Synthetic"))

    def protect(raw, kind):
        asset = str(uuid4())
        if kind == "python":
            found = source_fingerprints.fingerprint(raw)
            keys = {("TOKEN", window.digest) for window in found.windows} | {("AST", digest) for digest in found.structures}
        else:
            keys = {("WINNOW", key) for key in for_registry(raw)} if kind == "winnowing" else {("CDC", item.sha256) for item in cdc_chunks(raw)}
        with db.transaction() as s:
            s.add(TenantAsset(tenant_id=tenant, id=asset, label="Synthetic", size=len(raw), sha256=sha256(raw).hexdigest(), merkle_root="0" * 64))
            s.flush()
            s.add_all(TenantIndicator(tenant_id=tenant, asset_id=asset, kind=name, digest=digest) for name, digest in sorted(keys))
        return asset

    def run(data, **values):
        with db.transaction() as s:
            return tenant_inspection.inspect_tenant(s, tenant, data, **values)
    run.protect = protect
    return run


def cut(raw, size):
    return [raw[start:start + size] for start in range(0, len(raw), size)]


def lines(parts):
    return b"".join(b"part %d: %s\n" % (number, b64encode(part)) for number, part in enumerate(parts))


def noisy(part, number):
    """A part of a file between bytes that are not text."""
    return bytes([255, number]) + part + bytes([254, 0, number])


@pytest.mark.parametrize("size", [700, 1100, 1900])
def test_a_file_in_several_base64_values_is_put_together(registry, size):
    asset = registry.protect(LONG, "winnowing")
    parts = cut(LONG[:6 * size], size)
    for name, data in {
        "text": lines(parts), "small and unreadable": lines([noisy(part, number) for number, part in enumerate(parts)]),
        "zip": archived(lines(parts)), "twice": b"outer " + b64encode(lines(parts)) + b"\n",
        "each twice": lines([b"inner " + b64encode(part) + b" end" for part in parts]),
        "with other values": lines([item for part in parts for item in (part, OTHER[:len(part)])]),
    }.items():
        result = registry(data)
        assert (result.decision, result.matched_asset) == ("BLOCK", asset), name
        assert result.view_lineage[-1]["id"] == result.view_id


def test_content_defined_chunks_are_put_together(registry):
    raw = LONG + OTHER[::-1]
    asset = registry.protect(raw, "cdc")
    chunks = cdc_chunks(raw)
    parts = [raw[item.offset:item.offset + item.length] for item in chunks[:6]]
    single = [part for part in parts if len(part) >= 2048]
    assert registry(lines(parts)).matched_asset == asset
    assert registry(lines(single[:1])).decision == "ALLOW"  # one chunk is not enough


def test_too_little_together_or_one_part_again_is_no_match(registry):
    registry.protect(LONG, "winnowing")
    assert registry(lines(cut(LONG[:1500], 500))).decision == "ALLOW"
    assert registry(lines(cut(OTHER, 1100))).decision == "ALLOW"
    again = lines([b"%d " % number + LONG[:400] for number in range(8)])
    assert registry(again).decision == "ALLOW"  # many bytes, but fewer than four different fingerprints


def test_a_module_without_simple_functions_gets_a_source_profile(registry):
    asset = registry.protect(CLASSES, "python")
    changed = CLASSES.replace(b'"""A synthetic', b'"""Another synthetic').replace(b"limit = 40", b"limit = 41") + b"\n# note\n"
    for data, values in ((changed, {"format_hint": "py"}), (changed, {})):
        result = registry(data, **values)
        assert (result.decision, result.matched_asset) == ("BLOCK", asset)
    assert registry(ORIGINAL, format_hint="py").decision == "ALLOW"


MANUAL = ("Class work and other notes\n==========================\n\nThe following function is described on page 7.\n\n{code}\n\nfrom here on, the "
          "text continues.\nclass notes: see page 9\nif you need more, ask the workshop (room 4)\n")
CONTAINERS = {
    "fence": lambda code: "```python\n" + code + "```", "indented": lambda code: textwrap.indent(code, "    "),
    "list": lambda code: "1. First\n\n   ```\n" + textwrap.indent(code, "   ") + "   ```",
    "page": lambda code: "<h1>Page</h1>\n<pre>\n" + code.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") + "</pre>",
    "page with colours": lambda code: "<div><pre><code>" + code.replace(">", "&gt;").replace("return", '<span class="k">return</span>') + "</code></pre></div>",
    "after broken source": lambda code: "def broken(:\n    x = 1\n\n" + code,
    "in a broken class": lambda code: "class Outer(:\n" + textwrap.indent(code, "    "),
}
IMPORTS = "from os import path\nimport sys\n"


@pytest.mark.parametrize("name", CONTAINERS)
def test_source_in_another_text_is_compared(system, enterprise_client, registry, name):  # noqa: F811
    item = add(system, "Program", ORIGINAL)
    assert index(enterprise_client, item, ORIGINAL).json()["added"]
    assert policy(enterprise_client, "rs-policy-v8").status_code == 201
    asset = registry.protect(ORIGINAL, "python")
    text = MANUAL.replace("{code}", IMPORTS + "\n" + CONTAINERS[name](RENAMED.decode())).encode()
    response = submit(enterprise_client, text, filename="manual.md").json()
    assert response["reason"] == "SOURCE_FINGERPRINT_MATCH"
    match = next(entry for entry in response["scan"]["detection"]["profiles"] if entry["profile_id"] == source_fingerprints.PROFILE_ID)["matches"][0]
    start, stop = match["intervals"][0][0], match["intervals"][-1][1]
    assert text.index(b"calibrate") - 4 <= start < stop <= text.index(b"\n\nfrom here on") and stop - start > len(RENAMED) // 2
    assert registry(text).matched_asset == asset
    public = MANUAL.replace("{code}", IMPORTS + "\n" + CONTAINERS[name](CLASSES.decode())).encode()
    assert submit(enterprise_client, public, filename="manual.md").json()["state"] == "ALLOWED"
    assert registry(public).decision == "ALLOW"


ORDINARY = {
    "manual": MANUAL.replace("{code}", IMPORTS + "def shorten(...):\n    # left out\n"),
    "old source in a manual": MANUAL.replace("{code}", IMPORTS + "def show(x):\n    print x\n"),
    "letter": IMPORTS.replace("sys\n", "duty applies\n") + "class Monday (room 4)\nfrom there import taxes were paid\n",
    "one line of source": "from os import path\nimport sys\n" + "Ordinary words follow (in this file).\n" * 9,
}


@pytest.mark.parametrize("name", ORDINARY)
def test_ordinary_text_with_some_source_is_not_held(enterprise_client, registry, name):  # noqa: F811
    data = ORDINARY[name].encode()
    assert source_fingerprints.looks_like_python(data)
    registry.protect(ORIGINAL, "python")
    assert policy(enterprise_client, "rs-policy-v8").status_code == 201
    assert submit(enterprise_client, data, filename="note.txt").json()["state"] == "ALLOWED"
    assert registry(data).decision == "ALLOW"
    # A file that is declared as source has to be readable as a whole.
    assert submit(enterprise_client, data, filename="note.py").json()["state"] == "ERROR"
    assert registry(data, format_hint="py").decision == "INDETERMINATE"


HELD = {
    "unreadable definitions": b"from os import path\n" + b"def one(a:\n    a = 1\n    return a\n\n" * 20,
    "old source": b"import sys\nfrom os import path\n\ndef show(x):\n    y = x * 2\n    print y\n    return y\n",
    "too many tokens": b"def f(x):\n    return x\n" + b"f(1)\n" * 5000,
    "too long": b"def f(x):\n    return x\n" + b"f('%s')\n" % (b"a" * 60) * 2200,
}


@pytest.mark.parametrize("name", HELD)
def test_source_that_cannot_be_compared_is_still_held(enterprise_client, registry, name):  # noqa: F811
    registry.protect(ORIGINAL, "python")
    assert policy(enterprise_client, "rs-policy-v8").status_code == 201
    assert submit(enterprise_client, HELD[name], filename="note.txt").json()["state"] == "ERROR"
    assert registry(HELD[name]).decision == "INDETERMINATE"


def test_a_large_module_is_compared(enterprise_client, registry):  # noqa: F811
    unit = CLASSES.decode().split('"""\n', 1)[1] + "# " + "synthetic remark " * 30 + "\n"
    large = "".join(unit.replace("Shelf", f"Shelf{n}").replace("40", str(n)) for n in range(60)).encode()
    assert 64 * 1024 < len(large) < source_fingerprints.MAX_BYTES
    assert policy(enterprise_client, "rs-policy-v8").status_code == 201
    assert submit(enterprise_client, large, filename="large.py").json()["state"] == "ALLOWED"
    asset = registry.protect(large, "python")
    assert registry(large + b"\nlast = 1\n", format_hint="py").matched_asset == asset
