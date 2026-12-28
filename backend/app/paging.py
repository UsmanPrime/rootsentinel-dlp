"""Newest-first pages with a stable cursor. Rows that arrive while someone reads never repeat or hide another row."""

from base64 import urlsafe_b64decode, urlsafe_b64encode
from datetime import datetime
import json
from uuid import UUID

from sqlalchemy import literal, tuple_

from .db import UTCDateTime
from .errors import DomainError


PAGE = 50


class Page(list):
    """The rows of one page. ``next`` is the cursor of the following page, or None at the end."""

    next: str | None = None


def _encode(stamp, identifier):
    raw = json.dumps([stamp.isoformat() if stamp is not None else None, identifier], separators=(",", ":"))
    return urlsafe_b64encode(raw.encode("ascii")).rstrip(b"=").decode("ascii")


def _decode(cursor):
    try:
        if len(cursor) > 160:
            raise ValueError("Oversized cursor")
        stamp, identifier = json.loads(urlsafe_b64decode(cursor.encode("ascii") + b"=" * (-len(cursor) % 4)))
        when = datetime.fromisoformat(stamp) if stamp is not None else None
        if (when is not None and when.utcoffset() is None) or str(UUID(identifier)) != identifier:
            raise ValueError("Invalid cursor")
        return when, identifier
    except (ValueError, TypeError, AttributeError, OverflowError):
        raise DomainError("CURSOR_INVALID", 422) from None


def newest_first(s, query, stamp, identifier, cursor, key, view):
    """One page of ``query``. ``key`` reads the time and identifier of a row. Rows without a time come last, and they are
    read by a second query so that both can walk the same index. The caller has already scoped ``query``."""
    when, last = _decode(cursor) if cursor else (None, None)
    rows = []
    if last is None or when is not None:
        dated = query.where(stamp.is_not(None))
        if last is not None:
            dated = dated.where(tuple_(stamp, identifier) < tuple_(literal(when, UTCDateTime()), last))
        rows = s.execute(dated.order_by(stamp.desc(), identifier.desc()).limit(PAGE + 1)).all()
    if len(rows) <= PAGE:
        undated = query.where(stamp.is_(None))
        if last is not None and when is None:
            undated = undated.where(identifier < last)
        rows += s.execute(undated.order_by(identifier.desc()).limit(PAGE + 1 - len(rows))).all()
    result = Page(view(row) for row in rows[:PAGE])
    if len(rows) > PAGE:
        result.next = _encode(*key(rows[PAGE - 1]))
    return result
