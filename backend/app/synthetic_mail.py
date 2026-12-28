"""Bounded outbound SMTP submission to a configured loopback test mailbox."""

from base64 import b64decode
import codecs
from email.parser import BytesParser
from email.policy import SMTP
from hashlib import sha256
import re
from quopri import decodestring
import smtplib
import ssl

from sqlalchemy import select, tuple_

from .enterprise_archives import archive_kind, declared_kind
from .enterprise_inspect import LOCKED_DOCUMENT_SECONDS
from .enterprise_jobs import Organization, TenantAsset
from .errors import DomainError
from .tenant_inspection import FORMATS, STRUCTURED, inspect_tenant


MAILBOX = re.compile(r"[a-z0-9._+-]{1,48}@example\.test")
CONFIGURED_MAILBOX = re.compile(r"[a-z0-9._+-]{1,48}@[a-z0-9](?:[a-z0-9.-]{0,67}[a-z0-9])?")

MAX_HEADERS = 100
MAX_HEADER_BYTES = 64 * 1024
_ENCODED_WORD = re.compile(r"=\?[^?\s]+\?")
_COMPLETE_WORD = re.compile(r"=\?([^?\s*]+)(?:\*[^?\s]*)?\?([^?\s]*)\?([^?]*)\?=")
_EXTENDED_PARAMETER = re.compile(r"\*\s*=\s*\"?([^'\";\s]*)'[^']*'")
_WHOLE_ENCODING = re.compile(rb"[0-9A-Fa-f]{48,}|[A-Z2-7]{34,}={0,6}")


class AuthenticatedRelay:
    def __init__(self, host, port, account, credential, tls: ssl.SSLContext):
        if (not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", host) or port not in (465, 2465)
                or not CONFIGURED_MAILBOX.fullmatch(account) or not callable(credential)
                or not tls.check_hostname or tls.verify_mode != ssl.CERT_REQUIRED):
            raise ValueError("The outbound peer requires a pinned TLS endpoint and scoped account")
        self.host, self.port, self.account, self.credential, self.tls = host, port, account, credential, tls

    @property
    def identity(self):
        return self.host, self.port, self.account

    def submit(self, sender, recipient, data):
        if sender != self.account or not CONFIGURED_MAILBOX.fullmatch(recipient):
            raise DomainError("CONNECTOR_DESTINATION_DENIED", 403)
        try:
            with smtplib.SMTP_SSL(self.host, self.port, context=self.tls, timeout=4) as client:
                client.login(self.account, self.credential())
                if client.sendmail(sender, [recipient], data):
                    raise DomainError("SMTP_DELIVERY_UNCONFIRMED", 503)
        except (smtplib.SMTPException, OSError, UnicodeError):
            raise DomainError("SMTP_DELIVERY_UNCONFIRMED", 503) from None


def _require_decodable(raw):
    """The email parser guesses at an unknown character set or bad data in free text. Refuse those instead."""
    for charset, encoding, text in _COMPLETE_WORD.findall(raw):
        if encoding.lower() not in ("b", "q"):
            raise ValueError("Unsupported encoded word")
        data = (b64decode(text, validate=True) if encoding.lower() == "b"
                else decodestring(text.encode("ascii"), header=True))
        data.decode(charset, "strict")
    for charset in _EXTENDED_PARAMETER.findall(raw):
        codecs.lookup(charset or "us-ascii")


def _header_texts(part):
    """Every text a recipient can read from the headers of one part: source form, decoded values, parameters,
    display names and the attachment name. An encoded word that stays encoded was not understood."""
    source = [f"{name}: {' '.join(str(raw).split())}" for name, raw in part.raw_items()]
    decoded = []
    for line in source:
        _require_decodable(line)
    for value in part.values():
        decoded.append(str(value))
        decoded.extend(str(item) for item in getattr(value, "params", {}).values())
        decoded.extend(address.display_name for address in getattr(value, "addresses", ()))
    filename = part.get_filename()
    if filename:
        decoded += [filename, filename.rpartition(".")[0]]
    if any(_ENCODED_WORD.search(text) for text in decoded):
        raise ValueError("Undecodable header")
    return source, [text for text in decoded if text]


def _inspectable_headers(session, tenant, source, decoded):
    """Compare each value with the registry and return the views that the structured profile inspects further."""
    # Folding and encoded words may break an encoded value with spaces, so it is also read without them.
    joined = ["".join(text.split()) for text in decoded if len(text) >= 32 and text.split() not in ([], [text])]
    values = {text.encode("utf-8") for text in (*decoded, *joined)}
    protected = session.scalar(select(TenantAsset.id).where(
        TenantAsset.tenant_id == tenant, TenantAsset.retired.is_(False),
        tuple_(TenantAsset.size, TenantAsset.sha256).in_([(len(raw), sha256(raw).hexdigest()) for raw in values])).limit(1))
    if protected is not None:
        raise DomainError("SMTP_ATTACHMENT_BLOCKED", 409)
    whole = sorted(raw for raw in values if _WHOLE_ENCODING.fullmatch(raw))
    return ["\n\n".join(dict.fromkeys((*source, *decoded, *joined))).encode("utf-8"), *whole]


def inspect_message(session, tenant, data, sender, recipient, *, document_extractor=None, metrics=None):
    try:
        if (len(data) > 1024 * 1024 or not data.endswith(b"\r\n") or b"\n" in data.replace(b"\r\n", b"")
                or b"\r" in data.replace(b"\r\n", b"")):
            raise ValueError("Unsupported wire format")
        message = BytesParser(policy=SMTP.clone(raise_on_defect=True)).parsebytes(data)
        for header, mailbox in (("From", sender), ("To", recipient)):
            singular = message.get_all(header, ())
            if len(singular) != 1 or tuple(address.addr_spec for address in singular[0].addresses) != (mailbox,):
                raise ValueError("Invalid configured envelope")
        if any(name.casefold() in ("bcc", "cc", "return-path", "sender") or name.casefold().startswith("resent-")
               for name in message.keys()):
            raise ValueError("Unsupported recipient header")
        structured = session.get(Organization, tenant).inspection_profile == STRUCTURED
        pending, count, expanded, parts, source, decoded, header_bytes = [(message, 0)], 0, 0, [], [], [], 0
        while pending:
            part, depth = pending.pop()
            count += 1
            if count > 24 or depth > 4 or part.defects or any(value.defects for value in part.values()):
                raise ValueError("MIME inspection limit")
            header_bytes += sum(len(name) + len(raw) for name, raw in part.raw_items())
            if len(source) + len(part) > MAX_HEADERS or header_bytes > MAX_HEADER_BYTES:
                raise ValueError("Header inspection limit")
            raw_lines, values = _header_texts(part)
            source += raw_lines
            decoded += values
            if part.is_multipart():
                if part.get_content_type() != "multipart/mixed" or part.preamble or part.epilogue:
                    raise ValueError("Unsupported multipart content")
                children = part.get_payload()
                if len(children) + count + len(pending) > 24:
                    raise ValueError("MIME inspection limit")
                pending.extend((child, depth + 1) for child in children)
                continue
            filename = part.get_filename() or ""
            suffix = filename.rpartition(".")[2].casefold()
            kind = suffix if suffix in FORMATS else None
            if (part.get_content_type() not in ("text/plain", "application/octet-stream")
                    or (declared_kind(filename) == "unsupported" and not (structured and kind))
                    or (not structured and declared_kind(filename) is not None)
                    or part.get("Content-Transfer-Encoding", "7bit").lower() not in ("7bit", "base64", "quoted-printable")):
                raise ValueError("Unsupported attachment")
            raw = part.get_payload(decode=True)
            if raw is None or part.defects or (not structured and archive_kind(raw) is not None):
                raise ValueError("Incomplete attachment inspection")
            expanded += len(raw)
            if expanded > 1024 * 1024:
                raise ValueError("MIME inspection limit")
            if structured:
                parts.append((raw, kind))
                continue
            protected = session.scalar(select(TenantAsset.id).where(
                TenantAsset.tenant_id == tenant, TenantAsset.retired.is_(False), TenantAsset.size == len(raw),
                TenantAsset.sha256 == sha256(raw).hexdigest()).limit(1))
            if protected is not None:
                raise DomainError("SMTP_ATTACHMENT_BLOCKED", 409)
        headers = _inspectable_headers(session, tenant, source, decoded)
        if structured:
            outcome = inspect_tenant(session, tenant, data, parts=parts, headers=headers, document_extractor=document_extractor,
                                     metrics=metrics, seconds=LOCKED_DOCUMENT_SECONDS)
            if outcome.decision == "BLOCK":
                raise DomainError("SMTP_ATTACHMENT_BLOCKED", 409)
            if outcome.decision != "ALLOW":
                raise DomainError("SMTP_INSPECTION_INCOMPLETE", 409)
    except DomainError:
        raise
    except Exception:
        # The email parser can raise several distinct malformed-header and multipart exceptions.
        raise DomainError("SMTP_INSPECTION_INCOMPLETE", 409) from None


def submit_local(port, sender, recipient, data):
    if type(port) is not int or not 1024 <= port <= 65535 or not MAILBOX.fullmatch(sender) or not MAILBOX.fullmatch(recipient):
        raise ValueError("SMTP peer must be a configured loopback test mailbox")
    try:
        with smtplib.SMTP("127.0.0.1", port, timeout=4) as client:
            refused = client.sendmail(sender, [recipient], data)
            if refused:
                raise DomainError("SMTP_DELIVERY_UNCONFIRMED", 503)
    except (smtplib.SMTPException, OSError):
        raise DomainError("SMTP_DELIVERY_UNCONFIRMED", 503) from None
