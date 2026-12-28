"""Text that was recognized in a picture has wrong letters and other line breaks, so less of it is enough for a match."""
from random import Random
import textwrap

import pytest

from app import enterprise_inspect, scans

from .printed_note import NOTE
from .test_enterprise_transforms import enterprise_client, policy  # noqa: F401
from .test_printed_pdf import OTHER
from .test_profiles import add
from .test_short_encodings import scan
from .test_tenant_pieces import registry  # noqa: F401

PNG = b"\x89PNG\r\n\x1a\nSynthetic picture"


def recognized(text, wrong, width=80):
    """The text as a recognition program returns it: wrapped lines, and here and there another letter."""
    lines = [line for paragraph in text.splitlines() for line in textwrap.wrap(paragraph, width)]
    letters, random = list("\n".join(lines)), Random(5)
    for place in random.sample([n for n, letter in enumerate(letters) if letter.isalpha()], wrong):
        letters[place] = "l" if letters[place] != "l" else "1"
    return "".join(letters).encode() + b"\n\0"


class Recognizer:
    def __init__(self, text):
        self.text = text

    def extract(self, kind, data):
        assert kind == "ocr-png" and data == PNG
        return self.text


@pytest.fixture
def decide(system, enterprise_client, registry, monkeypatch):  # noqa: F811
    add(system, "note", NOTE.encode())
    registry.protect(NOTE.encode(), "winnowing")
    assert policy(enterprise_client).status_code == 201
    evaluate = enterprise_inspect.evaluate

    def run(text):
        reader = Recognizer(text)
        monkeypatch.setattr(scans.enterprise_inspect, "evaluate", lambda *a, **k: evaluate(*a, **k | {"document_extractor": reader}))
        decision = scan(enterprise_client, PNG, "page.png")
        return decision["outcome"], decision["reason"], registry(PNG, document_extractor=reader, format_hint="png").decision
    return run


@pytest.mark.parametrize("wrong", [0, 4, 8])
def test_a_protected_text_in_a_picture_is_blocked_with_some_wrong_letters(decide, wrong):
    outcome, _, structured = decide(recognized(NOTE, wrong))
    assert (outcome, structured) == ("BLOCK", "BLOCK")


def test_too_little_or_other_text_in_a_picture_is_allowed(decide):
    for text in (recognized(OTHER, 5), recognized(NOTE, 90), recognized(NOTE[:700], 0)):
        assert decide(text) == ("ALLOW", "NO_QUALIFYING_MATCH", "ALLOW")


def test_the_lower_limit_is_for_pictures_only(decide, enterprise_client, registry):  # noqa: F811
    text = ("Another heading\n" + "\n".join(NOTE.splitlines()[4:14]) + "\n" + OTHER).encode()
    assert decide(text + b"\0") == ("BLOCK", "INSPECTION_WINNOWING_THRESHOLD_MET", "BLOCK")
    assert scan(enterprise_client, text)["outcome"] == "ALLOW" and registry(text).decision == "ALLOW"
