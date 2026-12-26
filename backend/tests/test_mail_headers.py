"""Decoded header values and attachment names carry content. They are inspected, or the message is refused."""
from base64 import b32encode, b64encode
from hashlib import sha256
from uuid import uuid4

import pytest

from app.enterprise_jobs import Organization, TenantAsset
from app.errors import DomainError
from app.synthetic_mail import inspect_message
from app.tenant_inspection import EXACT, STRUCTURED

SENDER, RECIPIENT = "sender@example.test", "recipient@example.test"
SECRET = "Synthetic protected phrase number 4711"


@pytest.fixture(params=[EXACT, STRUCTURED])
def check(system, request):
    db, tenant = system[1], str(uuid4())
    with db.transaction() as s:
        s.add(Organization(id=tenant, name="Synthetic", inspection_profile=request.param))
        s.flush()
        raw = SECRET.encode()
        s.add(TenantAsset(tenant_id=tenant, id=str(uuid4()), label="Synthetic", size=len(raw),
                          sha256=sha256(raw).hexdigest(), merkle_root="0" * 64))

    def run(headers=(), disposition='attachment; filename="sample.bin"', kind="application/octet-stream", sender=SENDER):
        lines = ["From: " + sender, "To: " + RECIPIENT, *headers, "MIME-Version: 1.0",
                 'Content-Type: multipart/mixed; boundary="synthetic"', "", "--synthetic", "Content-Type: text/plain", "",
                 "Synthetic body", "--synthetic", "Content-Type: " + kind, "Content-Disposition: " + disposition, "",
                 "Synthetic attachment", "--synthetic--", ""]
        try:
            with db.transaction() as s:
                inspect_message(s, tenant, "\r\n".join(lines).encode("latin-1"), SENDER, RECIPIENT)
        except DomainError as error:
            return error.code
        return "SENT"

    run.structured = request.param == STRUCTURED
    return run


def word(text, charset="utf-8"):
    return f"=?{charset}?b?{b64encode(text.encode()).decode()}?="


def test_ordinary_headers_and_names_are_sent(check):
    assert check(["Subject: Synthetic weekly report", "Date: Mon, 21 Dec 2026 10:00:00 +0000", "Message-ID: <1@example.test>",
                  "X-Mailer: Synthetic client 1.0"]) == "SENT"
    assert check(["Subject: " + word("Résumé")], "attachment; filename*=utf-8''r%C3%A9sum%C3%A9.bin") == "SENT"
    assert check(sender=f"Synthetic Sender <{SENDER}>") == "SENT"


def test_protected_text_in_a_header_or_name_is_blocked(check):
    half = SECRET[:20], SECRET[20:]
    percent = "".join(f"%{value:02X}" for value in SECRET.encode())
    for name, arguments in {
        "subject": dict(headers=["Subject: " + SECRET]),
        "encoded word": dict(headers=["Subject: " + word(SECRET)]),
        "split encoded words": dict(headers=["Subject: " + word(half[0]) + "\r\n " + word(half[1])]),
        "custom header": dict(headers=["X-Synthetic: " + word(SECRET)]),
        "display name": dict(sender=f"{word(SECRET)} <{SENDER}>"),
        "file name": dict(disposition=f'attachment; filename="{SECRET}"'),
        "file name stem": dict(disposition=f'attachment; filename="{SECRET}.bin"'),
        "encoded file name": dict(disposition="attachment; filename*=utf-8''" + percent),
        "type name": dict(kind=f'application/octet-stream; name="{SECRET}"'),
        "other parameter": dict(kind=f'application/octet-stream; synthetic="{SECRET}"'),
    }.items():
        assert check(**arguments) == "SMTP_ATTACHMENT_BLOCKED", name


def test_encoded_content_in_a_header_or_name_is_decoded_by_the_structured_profile(check):
    if not check.structured:
        return  # the exact profile compares decoded values only
    encoded = b64encode(SECRET.encode()).decode()
    for name, arguments in {
        "subject": dict(headers=["Subject: note " + encoded]),
        "folded": dict(headers=["Subject: " + encoded[:20] + "\r\n " + encoded[20:]]),
        "encoded twice": dict(headers=["Subject: " + word(encoded)]),
        "hex": dict(headers=["X-Synthetic: " + SECRET.encode().hex()]),
        "hex and a space": dict(headers=["X-Synthetic: " + word(SECRET.encode().hex() + " ")]),
        "base32 and a tab": dict(headers=["X-Synthetic: " + word(b32encode(SECRET.encode()).decode() + "\t")]),
        "hex file name and a space": dict(disposition="attachment; filename*=utf-8''" + SECRET.encode().hex() + "%20"),
        "file name": dict(disposition=f'attachment; filename="{encoded}.bin"'),
        "comment": dict(headers=[f"Date: Mon, 21 Dec 2026 10:00:00 +0000 ({encoded})"]),
    }.items():
        assert check(**arguments) == "SMTP_ATTACHMENT_BLOCKED", name


def test_undecodable_or_oversized_headers_are_refused(check):
    for name, headers in {
        "charset": ["Subject: " + word("text", "x-synthetic-unknown")],
        "base64": ["Subject: =?utf-8?b?!!!!?="],
        "bytes": ["Subject: =?utf-8?q?=FF=FE?="],
        "parameter charset": ["X-Synthetic: a", "Content-Disposition: inline; filename*=x-synthetic-unknown''abc"],
        "encoding": ["Subject: =?utf-8?z?abcd?="],
        "unterminated": ["Subject: =?utf-8?b?YWJj"],
        "raw bytes": ["Subject: caf\xe9"],
        "too many": [f"X-Synthetic-{n}: value" for n in range(200)],
        "too long": ["X-Synthetic: " + "word " * 180] * 90,
    }.items():
        assert check(headers) == "SMTP_INSPECTION_INCOMPLETE", name
