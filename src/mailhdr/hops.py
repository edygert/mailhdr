"""Adapter from mail-parser ``received`` entries to ``Hop`` objects (origin-first order).

From-clause layouts by MTA
--------------------------
The ``from`` clause records three separate values: the HELO/EHLO argument, the reverse-DNS
(rDNS) name, and the connecting IP. MTAs place them differently:

- Postfix, Sendmail: ``from HELO (rdns [ip])``; an rDNS name of ``unknown`` means none.
- Exim: ``from rdns ([ip] helo=HELO)``, or ``from [ip] (helo=HELO)`` when there is no rDNS name.
- qmail: ``from rdns (HELO HELO) (ip)``; ``unknown`` means no rDNS name.
- Exchange: ``from HELO (ip)``.

Rule applied here: when a comment contains a ``HELO x`` or ``helo=x`` keyword, the HELO is ``x``
and the first token is the rDNS name. Otherwise the first token is the HELO, and the rDNS name is
the word directly before a bracketed IP literal inside a comment. ``unknown`` is never recorded as
an rDNS name. No rDNS name is inferred when the layout does not state one (for example Exim's
``from name ([ip])``, where the name is both the HELO and the rDNS name, yields only the HELO).

The IP is taken, in order of preference, from a bracketed literal in a comment (``[IPv4]``,
``[IPv6:...]``, ``[bare IPv6]``), a comment whose first word is an IP, or a first token that is
an IP literal. Every candidate is validated with ``ipaddress.ip_address``.

Dates
-----
mail-parser's ``date_utc`` is used when present. Otherwise the date text is tried against, in
order: ``email.utils.parsedate_to_datetime``; the same after removing fractional seconds
(``HH:MM:SS.mmm``, restored as microseconds); ``YYYY-MM-DD HH:MM:SS[.fraction] [+ZZZZ] [ZONE]``;
and ``MM/DD/YYYY HH:MM:SS`` (no zone, kept naive). A date that matches none of them is recorded as
the parse error ``received_date_unparsed``; a date without a zone as ``received_date_no_zone``.
Every timezone-aware timestamp is converted to UTC; ``timestamp_raw`` keeps the original date
text, including its offset. mail-parser's ``delay`` value is ignored because it is ``0`` when a
timestamp is missing; ``delay_s`` is recomputed from the parsed timestamps.

This module records parse results only. It determines no anomalies.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from ipaddress import ip_address
from typing import Any

from mailparser import MailParser

from mailhdr._tokens import extract_comments, strip_comments, unfold
from mailhdr.model import Hop, IPAddress

# Parse-error codes recorded in Hop.parse_errors.
RECEIVED_UNPARSED = "received_unparsed"
RECEIVED_DATE_UNPARSED = "received_date_unparsed"
RECEIVED_DATE_NO_ZONE = "received_date_no_zone"
RECEIVED_HEADER_DEFECT = "received_header_defect"

_RAW_ONLY_KEYS = frozenset({"raw", "hop", "delay"})

_IP_LITERAL_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]", re.IGNORECASE)
_HELO_KW_RE = re.compile(r"\bhelo(?:\s*=\s*|\s+|$)(\[[^\]]*\]|[^\s()\[\];,]*)", re.IGNORECASE)
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?\.?$")

# RFC 3848 / RFC 6531 "with" protocol types that state TLS: ESMTPS, ESMTPSA, LMTPS, LMTPSA,
# UTF8SMTPS, UTF8SMTPSA, UTF8LMTPS, UTF8LMTPSA. HTTPS (Exchange Online) is also TLS.
_TLS_PROTO_RE = re.compile(r"^(?:(?:UTF8)?(?:E?SMTP|LMTP)SA?|HTTPS)$", re.IGNORECASE)
# A "/TLS" component in the with value, as in Cisco "ESMTP/TLS/ECDHE-RSA-AES128-GCM-SHA256".
_TLS_WITH_RE = re.compile(r"/TLS\b", re.IGNORECASE)
# A TLS version or cipher inside a comment: "version=TLS1_3", "using TLSv1.3", "cipher=...".
_TLS_COMMENT_RE = re.compile(r"\bTLSv?1(?:[._]\d)?\b|\bSSLv[23]\b|\bcipher\b", re.IGNORECASE)

_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?"
    r"(?:\s*([+-])(\d{2}):?(\d{2}))?(?:\s+([A-Za-z]{1,5}))?$"
)
_US_RE = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4}) (\d{1,2}):(\d{2}):(\d{2})$")
# Fractional seconds in an otherwise RFC 5322 date: "Mon, 23 Dec 2024 02:56:45.719 +0000".
_FRACTION_RE = re.compile(r"(\d{1,2}:\d{2}:\d{2})\.(\d+)")
_UTC_NAMES = frozenset({"UT", "UTC", "GMT", "Z"})


def _ip(text: str) -> IPAddress | None:
    try:
        return ip_address(text)
    except ValueError:
        return None


def ip_literal(token: str) -> IPAddress | None:
    """Validate ``[IPv4]``, ``[IPv6:addr]``, ``[addr]``, or a bare address."""
    m = _IP_LITERAL_RE.fullmatch(token)
    return _ip(m.group(1)) if m else _ip(token)


def _hostname(word: str) -> str | None:
    """Return ``word`` without a trailing dot when it is a host name other than ``unknown``."""
    if not _HOSTNAME_RE.match(word) or _ip(word) is not None:
        return None
    name = word.rstrip(".")
    return None if name.lower() == "unknown" else name


def _ip_in_comments(comments: Sequence[str]) -> IPAddress | None:
    for c in comments:
        for m in _IP_LITERAL_RE.finditer(c):
            if (addr := _ip(m.group(1))) is not None:
                return addr
    for c in comments:
        words = c.split()
        if words and (addr := _ip(words[0].rstrip(",;"))) is not None:
            return addr
    return None


def _rdns_before_literal(comments: Sequence[str]) -> str | None:
    """The word directly before the first valid bracketed IP literal, as in ``(rdns [ip])``."""
    for c in comments:
        for m in _IP_LITERAL_RE.finditer(c):
            if _ip(m.group(1)) is None:
                continue
            prefix = c[: m.start()]
            if not prefix or not prefix[-1].isspace():
                return None
            words = prefix.split()
            return _hostname(words[-1]) if words else None
    return None


def parse_from_clause(value: str) -> tuple[str | None, str | None, IPAddress | None]:
    """Split an unfolded ``from`` clause value into ``(helo, rdns, ip)``."""
    outside = strip_comments(value).split()
    comments = extract_comments(value)
    first = outside[0] if outside else None

    helo_kw = None
    for c in comments:
        if (m := _HELO_KW_RE.search(c)) is not None:
            helo_kw = m
            break

    if helo_kw is not None:
        helo = helo_kw.group(1) or None
        rdns = _hostname(first) if first else None
    else:
        helo = first
        rdns = _rdns_before_literal(comments)

    ip = _ip_in_comments(comments)
    if ip is None and first is not None:
        ip = ip_literal(first)
    return helo, rdns, ip


def _first_word(value: str | None) -> str | None:
    if not value:
        return None
    words = strip_comments(value).split()
    return words[0] if words else None


def _is_tls(with_value: str | None, raw: str) -> bool:
    if with_value:
        word = _first_word(with_value)
        if word and _TLS_PROTO_RE.match(word):
            return True
        if _TLS_WITH_RE.search(strip_comments(with_value)):
            return True
    return any(_TLS_COMMENT_RE.search(c) for c in extract_comments(raw))


def _tz(sign: str, hh: str, mm: str) -> timezone:
    delta = timedelta(hours=int(hh), minutes=int(mm))
    return timezone(-delta if sign == "-" else delta)


def _parse_rfc5322(text: str) -> datetime | None:
    """``parsedate_to_datetime``, with RFC 5322 ``-0000`` (UTC, no local zone) returned as UTC."""
    try:
        dt = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if dt.tzinfo is None and re.search(r"-0000\b", text):
        dt = dt.replace(tzinfo=UTC)
    return dt


def parse_date(text: str) -> datetime | None:
    """Parse a header date with the fallback chain described in the module docstring.

    Returns an aware datetime in the original offset, a naive datetime when the text has no
    zone, or None. RFC 5322 ``-0000`` (UTC with no local-zone information) returns UTC.
    """
    text = strip_comments(unfold(text))
    if not text:
        return None
    if (dt := _parse_rfc5322(text)) is not None:
        return dt
    if (m := _FRACTION_RE.search(text)) is not None:
        dt = _parse_rfc5322(text[: m.start()] + m.group(1) + text[m.end() :])
        if dt is not None:
            return dt.replace(microsecond=int(m.group(2)[:6].ljust(6, "0")))
    if (m := _ISO_RE.match(text)) is not None:
        y, mo, d, h, mi, s, frac, sign, oh, om, zone = m.groups()
        micro = int((frac or "0")[:6].ljust(6, "0"))
        try:
            if sign:
                tz: timezone | None = _tz(sign, oh, om)
            elif zone and zone.upper() in _UTC_NAMES:
                tz = UTC
            else:
                tz = None
            return datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), micro, tzinfo=tz)
        except ValueError:
            return None
    if (m := _US_RE.match(text)) is not None:
        mo, d, y, h, mi, s = (int(g) for g in m.groups())
        try:
            return datetime(y, mo, d, h, mi, s)
        except ValueError:
            return None
    return None


def _date_from_raw(raw: str) -> str | None:
    """The text after the last ``;`` of an unparsed header, where RFC 5322 puts the date."""
    if ";" not in raw:
        return None
    tail = raw.rsplit(";", 1)[1].strip()
    return tail or None


def _str(entry: Mapping[str, Any], key: str) -> str | None:
    value = entry.get(key)
    if value is None:
        return None
    text = unfold(str(value)).strip()
    return text or None


def _for_addr(value: str | None) -> str | None:
    if not value:
        return None
    text = strip_comments(value)
    if text.startswith("<") and text.endswith(">"):
        text = text[1:-1].strip()
    return text or None


def _hop_from_entry(index: int, entry: Mapping[str, Any], raw: str) -> Hop:
    hop = Hop(index=index, raw=raw)
    unfolded_raw = unfold(raw)

    if set(entry) <= _RAW_ONLY_KEYS:
        hop.parse_errors.append(RECEIVED_UNPARSED)
        date_text = _date_from_raw(unfolded_raw)
        hop.timestamp_raw = date_text
        if date_text is not None:
            hop.timestamp = parse_date(date_text)
        hop.tls = _is_tls(None, unfolded_raw)
    else:
        from_value = _str(entry, "from")
        if from_value:
            hop.from_helo, hop.from_rdns, hop.from_ip = parse_from_clause(from_value)
        hop.by_host = _first_word(_str(entry, "by"))
        with_value = _str(entry, "with")
        hop.with_proto = (strip_comments(with_value) or None) if with_value else None
        hop.tls = _is_tls(with_value, unfolded_raw)
        id_value = _str(entry, "id")
        hop.id = (strip_comments(id_value) or None) if id_value else None
        hop.for_addr = _for_addr(_str(entry, "for"))
        hop.timestamp_raw = _str(entry, "date")
        date_utc = entry.get("date_utc")
        if date_utc:
            hop.timestamp = datetime.fromisoformat(str(date_utc))
        elif hop.timestamp_raw is not None:
            hop.timestamp = parse_date(hop.timestamp_raw)

    if hop.timestamp is not None and hop.timestamp.tzinfo is not None:
        hop.timestamp = hop.timestamp.astimezone(UTC)
    if hop.timestamp_raw is not None:
        if hop.timestamp is None:
            hop.parse_errors.append(RECEIVED_DATE_UNPARSED)
        elif hop.timestamp.tzinfo is None:
            hop.parse_errors.append(RECEIVED_DATE_NO_ZONE)
    return hop


def _aware(ts: datetime | None) -> bool:
    return ts is not None and ts.tzinfo is not None


def compute_delays(hops: Sequence[Hop]) -> None:
    """Set ``delay_s`` = this hop's timestamp minus the previous hop's, in seconds.

    Hop 1 and every hop where either timestamp is missing or naive get None.
    """
    prev: Hop | None = None
    for hop in hops:
        hop.delay_s = None
        if prev is not None and _aware(prev.timestamp) and _aware(hop.timestamp):
            assert prev.timestamp is not None and hop.timestamp is not None
            hop.delay_s = (hop.timestamp - prev.timestamp).total_seconds()
        prev = hop


def _attach_defects(hops: list[Hop], defects: Sequence[Mapping[str, Any]], raws: Sequence[str]):
    """Attach each ``received_header_defects`` entry to its hop.

    ``occurrence`` is the 0-based index N in file order (top first), so hop = len(raws) - N.
    When ``occurrence`` is absent or out of range, the defect's ``raw`` is matched against the
    raw header values instead.
    """
    count = len(raws)
    for defect in defects:
        n = defect.get("occurrence")
        if not isinstance(n, int) or not 0 <= n < count:
            raw = defect.get("raw")
            n = next((i for i, r in enumerate(raws) if r == raw), None)
            if n is None:
                continue
        reason = defect.get("reason", "unknown")
        recovered = "true" if defect.get("recovered") else "false"
        hops[count - n - 1].parse_errors.append(
            f"{RECEIVED_HEADER_DEFECT}: {reason} (recovered={recovered})"
        )


def build_hops(
    received: Sequence[Mapping[str, Any]],
    received_raw: Sequence[str],
    defects: Sequence[Mapping[str, Any]] = (),
) -> list[Hop]:
    """Convert mail-parser hop dicts (origin-first) to ``Hop`` objects.

    ``received_raw`` is in file order (top first); entry ``len - k`` is the raw value of hop k.
    """
    raws_origin_first = list(reversed(received_raw))
    hops: list[Hop] = []
    for k, entry in enumerate(received, start=1):
        if len(raws_origin_first) == len(received):
            raw = raws_origin_first[k - 1]
        else:
            raw = str(entry.get("raw", ""))
        hops.append(_hop_from_entry(k, entry, raw))
    if len(received_raw) == len(hops):
        _attach_defects(hops, defects, received_raw)
    compute_delays(hops)
    return hops


def hops_from_parsed(parsed: MailParser) -> list[Hop]:
    """Build hops from a parsed message."""
    return build_hops(parsed.received, parsed.received_raw, parsed.received_header_defects)
