"""A canary is so short that its encoding is easily one value among ordinary text. It has to be found there as well."""
from base64 import b32encode
from hashlib import md5, sha1, sha256, sha512
from io import BytesIO
from zipfile import ZipFile

import pytest

from app import enterprise_inspect
from app.canaries import SYNTHETIC_TOKEN

from .rescan_support import add_canary
from .test_enterprise_transforms import enterprise_client, inspect_views, policy  # noqa: F401
from .test_profiles import add

TOKEN = SYNTHETIC_TOKEN.encode()
BOM = b"\xef\xbb\xbf"
CANARIES = {"exact": TOKEN, "space": TOKEN[:14] + b" " + TOKEN[14:], "lf": TOKEN[:14] + b"\n" + TOKEN[14:],
            "crlf": TOKEN[:14] + b"\r\n" + TOKEN[14:]}
CODES = {"hex": lambda raw: raw.hex().encode(), "upper-hex": lambda raw: raw.hex().upper().encode(), "base32": b32encode,
         "unpadded-base32": lambda raw: b32encode(raw).rstrip(b"="), "lower-base32": lambda raw: b32encode(raw).lower()}
PROSE = b"The committee met on Monday and agreed on the next steps.\n" * 40
HASHES = b"".join(sha256(b"%d" % n).hexdigest().encode() + b"  file-%d.bin\n" % n for n in range(60))


def archived(data):
    output = BytesIO()
    with ZipFile(output, "w") as target:
        target.writestr("readme.txt", b"Synthetic words.\n")
        target.writestr("note.txt", data)
    return output.getvalue()


FORMS = {
    "whole": lambda e: e, "lf": lambda e: e + b"\n", "crlf": lambda e: e + b"\r\n", "blank-lines": lambda e: b"\n\n" + e + b"\n\n",
    "spaces": lambda e: b"  " + e + b" \t\n", "bom": lambda e: BOM + e, "bom-crlf": lambda e: BOM + e + b"\r\n",
    "wrapped": lambda e: e[:32] + b"\n" + e[32:] + b"\n",
    "label": lambda e: b"Reference: " + e, "label-lf": lambda e: b"ref=" + e + b"\n", "label-crlf": lambda e: b"Reference:\r\n" + e + b"\r\n",
    "bom-label": lambda e: BOM + b"token " + e + b"\r\n", "quoted": lambda e: b'{"reference": "' + e + b'", "count": 3}\n',
    "prefixed": lambda e: b"value 0x" + e + b";\n", "glued": lambda e: b"xa" + e + b"\n", "glued-pair": lambda e: b"zab" + e + b"\n",
    "label-wrapped": lambda e: b"Reference:\n" + e[:32] + b"\n" + e[32:] + b"\nEnd of the note.\n",
    "long-text": lambda e: PROSE + b"The reference is " + e + b" as before.\n" + PROSE, "own-line": lambda e: PROSE + e + b"\n" + PROSE,
    "long-crlf": lambda e: (PROSE + b"Reference " + e + b".\n" + PROSE).replace(b"\n", b"\r\n"),
    "utf16": lambda e: (b"Reference: " + e + b"\n").decode().encode("utf-16"), "among-hashes": lambda e: HASHES + e + b"  note.txt\n" + HASHES,
}
CONTENT = {f"{canary}/{code}/{form}": wrap(encode(raw)) for canary, raw in CANARIES.items() for code, encode in CODES.items()
           for form, wrap in FORMS.items()}
# Letters directly in front of lower case Base32 make the whole file one damaged value. It is held, as before.
DAMAGED = [f"{canary}/lower-base32/{form}" for canary in CANARIES for form in ("glued", "glued-pair")]
CONTENT |= {f"zip/{name}": archived(data) for name, data in list(CONTENT.items())}


def scan(client, data, filename="note.txt"):
    response = client.post("/api/v1/scans", params={"filename": filename}, content=data, headers={"Content-Type": "application/octet-stream"})
    assert response.status_code in (200, 201), response.text
    return response.json()["decision"]


@pytest.fixture
def unlimited(monkeypatch):
    """The matrix sends more scans in a minute than one account may."""
    from app import gateway_api
    monkeypatch.setattr(gateway_api.TransferLimiter, "check", lambda self, actor: None)


@pytest.mark.parametrize("rule_set", ["rs-policy-v7", "rs-policy-v8"])
def test_every_encoded_canary_is_blocked(system, enterprise_client, unlimited, rule_set):  # noqa: F811
    add_canary(system, TOKEN, synthetic=False)
    assert policy(enterprise_client, rule_set).status_code == 201
    missed = {}
    for name, data in CONTENT.items():
        decision = scan(enterprise_client, data)
        expected = ("INDETERMINATE", "INSPECTION_MALFORMED") if name.removeprefix("zip/") in DAMAGED else ("BLOCK", "CANARY_TOKEN_MATCHED")
        if (decision["outcome"], decision["reason"]) != expected:
            missed[name] = (decision["outcome"], decision["reason"])
    assert not missed, f"{len(missed)} of {len(CONTENT)}: {missed}"


def test_a_revoked_or_unknown_canary_does_not_hold_the_file(system, enterprise_client, unlimited):  # noqa: F811
    assert policy(enterprise_client).status_code == 201
    for form in ("label", "long-text", "own-line", "among-hashes", "quoted"):
        assert scan(enterprise_client, FORMS[form](TOKEN.hex().encode()))["outcome"] == "ALLOW", form


SHORT = b"Synthetic key 7731-A for lab 4"  # 30 bytes
LONG = b"".join(b"Protected synthetic paragraph number %d.\n" % n for n in range(400))


def in_lines(data, width, newline=b"\n"):
    return newline.join(data[index:index + width] for index in range(0, len(data), width))


def test_protected_content_is_found_in_a_value_inside_other_text(system, enterprise_client, unlimited):  # noqa: F811
    add(system, "Short", SHORT)
    add(system, "Long", LONG)
    assert policy(enterprise_client).status_code == 201
    missed = []
    for code, encode in CODES.items():
        for name, raw in (("short", SHORT), ("long", LONG)):
            encoded = encode(raw)
            for form in ("label", "label-crlf", "quoted", "long-text", "utf16", "among-hashes"):
                if scan(enterprise_client, FORMS[form](encoded))["outcome"] != "BLOCK":
                    missed.append((code, name, form))
        for newline in (b"\n", b"\r\n"):
            wrapped = b"Attachment:" + newline + in_lines(encode(LONG), 76, newline) + newline + b"End of the note." + newline
            if scan(enterprise_client, wrapped)["outcome"] != "BLOCK":
                missed.append((code, "wrapped", newline))
    archive = b"data " + archived(LONG).hex().encode() + b" end\n"
    if scan(enterprise_client, archive)["outcome"] != "BLOCK":
        missed.append(("hex", "archive"))
    assert not missed


def test_a_value_inside_another_encoding_is_found(system, enterprise_client, unlimited):  # noqa: F811
    from base64 import b64encode
    add_canary(system, TOKEN, synthetic=False)
    assert policy(enterprise_client).status_code == 201
    inner = b"Reference: " + TOKEN.hex().encode() + b" for the review.\n"
    for data in (b64encode(inner), b"note " + b64encode(inner) + b" end", b"note " + b64encode(b"data " + b64encode(inner)),
                 inner.hex().encode(), b"note " + inner.hex().encode() + b" end\n", b"note " + b32encode(inner) + b"\n",
                 b"note " + b64encode(TOKEN).hex().encode() + b"\n", b"note " + TOKEN.hex().encode().hex().encode() + b"\n"):
        assert scan(enterprise_client, data)["reason"] == "CANARY_TOKEN_MATCHED", data[:60]


def filled(line, size):
    out, total, number = [], 0, 0
    while total < size:
        out.append(line(number))
        total += len(out[-1])
        number += 1
    return b"".join(out)


ORDINARY = {
    "sha256-list": lambda n: sha256(b"%d" % n).hexdigest().encode() + b"  file-%d.bin\n" % n,
    "sha512-list": lambda n: sha512(b"%d" % n).hexdigest().upper().encode() + b" *file-%d.bin\r\n" % n,
    "mixed-hashes": lambda n: b"entry %d\n" % n + b"".join(kind(b"%d" % n).hexdigest().encode() + b"\n" for kind in (sha1, sha256, sha512)),
    "hash-column": lambda n: b"digest\n" if not n else sha256(b"%d" % n).hexdigest().encode() + b"\n",
    "sequence": lambda n: b">sample %d\n" % n + b"".join(bytes(b"ACDEFGHIKLMNPQRSTVWY"[b % 20] for b in sha512(b"%d.%d" % (n, k)).digest()) + b"\n" for k in range(20)),
    "secret-codes": lambda n: b"user%d," % n + b32encode(sha256(b"%d" % n).digest()).rstrip(b"=") + b"\n",
    "dump": lambda n: b"%08d  " % n + b" ".join(b"%02x" % b for b in md5(b"%d" % n).digest()) + b"  |................|\n",
}


@pytest.mark.parametrize("size", [40_000, 1_040_000], ids=["usual", "largest"])
@pytest.mark.parametrize("name", ORDINARY)
def test_ordinary_files_with_many_values_are_allowed(system, enterprise_client, unlimited, monkeypatch, name, size):  # noqa: F811
    monkeypatch.setattr(enterprise_inspect, "WALL_SECONDS", 60.0)  # this is about the budgets, not about the machine
    add(system, "Same length as a hash", b"Synthetic text of 32 characters.")
    assert policy(enterprise_client).status_code == 201
    assert scan(enterprise_client, filled(ORDINARY[name], size))["outcome"] == "ALLOW"
