"""Files that are made to be slow or large for the inspection. Every one gets an answer inside the limits of time and memory."""
from base64 import b64encode
from random import Random
from time import perf_counter
import tracemalloc

import pytest

from app import enterprise_inspect, scans, tenant_inspection

from .printed_note import NOTE
from .rescan_support import add_canary
from .test_document_files import Direct, pdf
from .test_enterprise_transforms import enterprise_client, policy  # noqa: F401
from .test_printed_pdf import pages, paper
from .test_profiles import add
from .test_source_fingerprints import ORIGINAL, index
from .test_short_encodings import scan, unlimited  # noqa: F401
from .test_tenant_pieces import registry  # noqa: F401

SIZE = 1_000_000
MEMORY = 192 * 1024 * 1024
NOISE = Random(7).randbytes(SIZE)
PLAIN = NOTE.encode()


def filled(unit, size=SIZE):
    return (unit * (size // len(unit) + 1))[:size]


def values(size, total=SIZE * 3 // 4, raw=NOISE):
    return b"\n".join(b64encode(raw[start:start + size]) + b" ." for start in range(0, total, size))[:SIZE]


HOSTILE = {
    "one long line": filled(b"word "), "only blanks": filled(b" "), "blanks and breaks": filled(b" \n\t\r\n"),
    "starts of a canary": filled(b"RSC1-"), "divided starts": filled(b"R SC1-"), "nearly a canary": filled(b"RSC1-" + b"A" * 25 + b" "),
    "canaries with a break": filled(b"RSC1-ABCDEFGH IJKLMNOPQRSTUVWXYZ\n"), "body without an end": b"RSC1-" + filled(b"A"),
    "many small values": values(30), "many values": values(200), "values of one block": values(1100), "large values": values(5000),
    "many readable values": values(600, raw=filled(PLAIN)), "values in values": b64encode(b64encode(values(200, 200_000)) + b" " + values(90, 100_000)),
    "one value": b64encode(NOISE[:SIZE * 3 // 4]),
    "definitions": filled(b"def f(a, b):\n    return a\n"), "broken definitions": filled(b"def f(a, b:\n    return a\n"),
    "short statements": b"class A:\n    x = 1\n" + filled(b"a=1;"), "formatted text": b"class A:\n    x = 1\nx=f'" + filled(b"{a}", 120_000) + b"'\n",
    "markup": b"class A:\n    x = 1\n" + filled(b"<b><i>"), "deep blocks": b"class A:\n    x = 1\n" + b"".join(b" " * n + b"if a:\n" for n in range(1300)),
}
PRINTED = {
    "many pages": [["Synthetic words on a page"]] * 16, "too many pages": [["Synthetic words"]] * 17,
    "long lines": [["word " * 1500] * 1] * 16, "one word": [["a" * 7900]] * 16, "blanks": [["a" + " " * 7800 + "b"]] * 16,
    "hyphens": pages(["ab-"] * 8000, 500), "one letter lines": pages(["a"] * 8000, 500), "empty pages": [b""] * 15 + [["Synthetic words"]],
    "values": pages(values(48, 60_000).decode().splitlines(), 60)[:16], "definitions": pages(["def f(a:", "    return a"] * 2000, 260)[:16],
}


@pytest.fixture
def measured(monkeypatch):
    """Time and memory of the inspection alone. The steps of rs-policy-v1 to v6 come before it and have their own limits."""
    seen = []

    def watch(module, name, seconds, values):
        inspect = getattr(module, name)

        def run(*args, **kwargs):
            started = perf_counter()
            answer = inspect(*args, **kwargs | values)
            spent = perf_counter() - started
            tracemalloc.start()
            try:
                inspect(*args, **kwargs | values)
                peak = tracemalloc.get_traced_memory()[1]
            finally:
                tracemalloc.stop()
            seen.append((round(spent, 2), peak >> 20))
            # The clock is read between two steps, so one step can follow after the limit.
            assert spent < seconds + 1.5 and peak < MEMORY, (name, spent, peak)
            return answer
        monkeypatch.setattr(module, name, run)
    yield watch
    print(seen)


@pytest.mark.parametrize("name", HOSTILE)
def test_a_hostile_file_gets_an_answer_in_time(system, enterprise_client, unlimited, registry, measured, name):  # noqa: F811
    item = add(system, "Program", ORIGINAL)
    assert index(enterprise_client, item, ORIGINAL).json()["added"]
    add_canary(system)
    assert policy(enterprise_client, "rs-policy-v8").status_code == 201
    registry.protect(PLAIN, "winnowing")
    registry.protect(ORIGINAL, "python")
    registry.protect(filled(PLAIN, 60_000), "cdc")
    measured(scans.enterprise_inspect, "evaluate", enterprise_inspect.WALL_SECONDS, {})
    measured(tenant_inspection, "inspect_tenant", enterprise_inspect.WALL_SECONDS, {})
    assert scan(enterprise_client, HOSTILE[name])["outcome"] in ("ALLOW", "BLOCK", "INDETERMINATE")
    assert registry(HOSTILE[name], seconds=enterprise_inspect.WALL_SECONDS).decision in ("ALLOW", "BLOCK", "INDETERMINATE")


@pdf
@pytest.mark.parametrize("name", PRINTED)
def test_a_hostile_pdf_gets_an_answer_in_time(system, enterprise_client, unlimited, registry, measured, name):  # noqa: F811
    add_canary(system)
    assert policy(enterprise_client, "rs-policy-v8").status_code == 201
    registry.protect(PLAIN, "winnowing")
    registry.protect(ORIGINAL, "python")
    limit, reader = enterprise_inspect.DOCUMENT_WALL_SECONDS, {"document_extractor": Direct()}
    measured(scans.enterprise_inspect, "evaluate", limit, reader)
    measured(tenant_inspection, "inspect_tenant", limit, reader)
    data = paper(PRINTED[name])
    outcome, decision = scan(enterprise_client, data, "note.pdf")["outcome"], registry(data, format_hint="pdf").decision
    if name in ("too many pages", "definitions"):
        assert (outcome, decision) == ("INDETERMINATE", "INDETERMINATE")
