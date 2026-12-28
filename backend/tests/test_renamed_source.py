"""A copy of a module in which every name of its own was changed, and which a formatter wrote again."""
import re

import pytest

from .test_source_fingerprints import compare

MODULE = b'''import json
from pathlib import Path


class DeviceLedger:
    limit = 40

    def __init__(self, folder, owner="workshop"):
        self.folder = Path(folder)
        self.owner = owner
        self.entries = []

    def record(self, device, reading, *, comment=''):
        result = {"device": device, "reading": round(reading, 3), 'comment': comment}
        if len(self.entries) >= self.limit:
            self.entries.pop(0)
        self.entries.append(result)
        return result

    def average(self, device):
        readings = [entry["reading"] for entry in self.entries if entry["device"] == device]
        return sum(readings) / len(readings) if readings else None

    def store(self, name):
        target = self.folder / f"{name}.json"
        target.write_text(json.dumps({"owner": self.owner, "entries": self.entries}, indent=2), encoding="utf-8")
        return target


def compare_ledgers(first, second, devices):
    differences = {}
    for device in devices:
        left, right = first.average(device), second.average(device)
        if left is None or right is None:
            continue
        differences[device] = abs(left - right)
    return sorted(differences.items(), key=lambda pair: pair[1], reverse=True)


def fetch(connection, query):
    result = connection.execute(query)
    return [row.result for row in result.rows if row.result is not None]
'''
NAMES = {b"DeviceLedger": b"Karst", b"folder": b"onyx", b"owner": b"fjord", b"entries": b"grove", b"record": b"delta", b"device": b"quill",
         b"reading": b"tide", b"comment": b"ember", b"average": b"mesa", b"store": b"dune", b"target": b"reef", b"compare_ledgers": b"basalt",
         b"first": b"alder", b"second": b"birch", b"devices": b"cedar", b"differences": b"maple", b"left": b"rowan", b"right": b"hazel",
         b"pair": b"aspen", b"readings": b"larch", b"entry": b"holly", b"limit": b"elder", b"name": b"yew", b"connection": b"plum",
         b"query": b"pear", b"row": b"fig"}
OTHER = b'''import csv
from pathlib import Path


class GuestBook:
    def __init__(self, place, host="reception"):
        self.place = Path(place)
        self.host = host
        self.guests = []

    def welcome(self, guest):
        self.guests.append(guest)
        return f"Good morning, {guest}"

    def export(self, title):
        with (self.place / title).open("w", newline="") as handle:
            writer = csv.writer(handle)
            for number, guest in enumerate(self.guests, 1):
                writer.writerow([number, guest, self.host])


def longest(names):
    best = ""
    for name in names:
        if len(name) > len(best):
            best = name
    return best
'''


def renamed(source):
    """Outside strings only. ``result`` becomes another name where it is a variable, not where it is an attribute."""
    parts = re.split(rb"""(f?"[^"\n]*"|'[^'\n]*')""", source)
    for number in range(0, len(parts), 2):
        parts[number] = re.sub(rb"(?<!row\.)\bresult\b", b"cobalt", parts[number])
        parts[number] = re.sub(rb"[A-Za-z_]+", lambda word: NAMES.get(word[0], word[0]), parts[number])
    return b"".join(parts).replace(b'f"{name}', b'f"{yew}')


def formatted(source):
    return (source.replace(b"''", b'""').replace(b"'comment'", b'"comment"')
            .replace(b"reverse=True)", b"reverse=True,\n    )").replace(b"(self, device):", b"(\n        self,\n        device,\n    ):"))


COPIES = {"other names": renamed(MODULE), "another format": formatted(MODULE), "both": renamed(formatted(MODULE)),
          "beside other source": renamed(formatted(MODULE)) + b"\n\n" + OTHER.partition(b"\n\n\n")[2].partition(b"\n\n\n")[2]}


@pytest.mark.parametrize("name", COPIES)
def test_a_copy_with_other_names_and_another_format_is_found(name):
    copy = COPIES[name]
    compile(copy, "copy", "exec")
    assert copy != MODULE
    result, tokens = compare(copy, MODULE)
    assert result.qualifies(tokens)


def test_a_module_that_follows_the_same_pattern_is_no_match():
    for data, protected in ((OTHER, MODULE), (MODULE, OTHER), (renamed(OTHER), MODULE)):
        result, tokens = compare(data, protected)
        assert not result.qualifies(tokens)


def test_another_value_or_an_unknown_name_is_a_difference():
    """Only names that the source binds itself are replaced."""
    whole, _ = compare(MODULE, MODULE)
    for old, new in ((b'"reading"', b'"weight"'), (b"write_text", b"write_bytes"), (b"sum(", b"max(")):
        changed, _ = compare(MODULE.replace(old, new), MODULE)
        assert changed.matched_tokens < whole.matched_tokens
