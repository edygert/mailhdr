"""Adapter from mail-parser ``received`` entries to ``Hop`` objects (origin-first order).

From-clause layouts by MTA
--------------------------
The ``from`` clause records three separate values: the HELO/EHLO argument, the reverse-DNS
(rDNS) name, and the connecting IP. MTAs place them differently:

- Postfix, Sendmail: ``from HELO (rdns [ip])`` (RFC 5321 section 4.4: the EHLO name, then the
  TCP-info comment with the reverse-DNS name and the address literal); Postfix writes an rDNS
  name of ``unknown`` when the reverse lookup found no name.
- Exim: ``from rdns ([ip] helo=HELO)``, or ``from [ip] (helo=HELO)`` when there is no rDNS name.
- qmail: ``from rdns (HELO HELO) (ip)``; ``unknown`` when the reverse lookup found no name.
- Exchange: ``from HELO (ip)``.

Rule applied here: when a comment contains an explicit ``HELO x`` or ``helo=x`` keyword, the HELO
is ``x`` and the first token is the rDNS name. Otherwise the first token is the HELO (the RFC 5321
position), and the rDNS name is the word directly before a bracketed IP literal inside a
comment. ``unknown`` is recorded as written. No rDNS name is inferred when the layout does not
state one (for example Exim's ``from name ([ip])``, where the name is both the HELO and the rDNS
name, yields only the HELO). The from-clause comments are kept as written in ``from_comments``.

The IP is taken, in order of preference, from a bracketed literal in a comment (``[IPv4]``,
``[IPv6:...]``, ``[bare IPv6]``), a comment whose first word is an IP, or a first token that is
an IP literal. Every candidate is validated with ``ipaddress.ip_address``. An IP elsewhere in the
from clause gives no ``from_ip`` and the parse error ``received_from_ip_nonstandard``.

TLS
---
``tls`` is True when the header states TLS, False when it states that no TLS was used, and None
when it states neither or both (``tls_state``). The stating text is kept in ``tls_evidence``.

Dates
-----
mail-parser's ``date_utc`` is used only for a date with an RFC 5322 numeric offset or no zone,
whose text needs no rewriting. Otherwise the date text is tried against, in order:
``email.utils.parsedate_to_datetime``; the same after removing fractional seconds
(``HH:MM:SS.mmm``, restored as microseconds); ``YYYY-MM-DD HH:MM:SS[.fraction] [+ZZZZ] [ZONE]``;
and ``MM/DD/YYYY HH:MM:SS`` (no zone, kept naive). A 12-hour time and an offset written with a
colon are rewritten to RFC 5322 form first. A 2- or 3-digit year read by
``parsedate_to_datetime`` is corrected to the RFC 5322 section 4.3 rule (00–49 is 20yy, 50–99 is
19yy, 3 digits add 1900). A date whose zone is invalid or unknown keeps its wall-clock time with
no offset. Parse errors: ``received_date_unparsed``, ``received_date_no_zone``,
``received_date_invalid_zone``, ``received_date_unknown_zone``, ``received_date_nonstandard``
(not RFC 5322 syntax), and ``received_date_weekday_mismatch`` (the weekday contradicts the date).
Every timezone-aware timestamp is converted to UTC; ``timestamp_raw`` keeps the original date
text, including its offset. mail-parser's ``delay`` value is ignored because it is ``0`` when a
timestamp is missing; ``delay_s`` is recomputed from the parsed timestamps, and is None when
either timestamp is missing, naive, or contradicted by its weekday.

This module records parse results only. It determines no anomalies.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from ipaddress import ip_address
from typing import Any

from mailparser import MailParser

from mailhdr._tokens import extract_comments, split_top_level, strip_comments, unfold
from mailhdr.artifacts import find_ips
from mailhdr.model import Hop, IPAddress

# Parse-error codes recorded in Hop.parse_errors.
RECEIVED_UNPARSED = "received_unparsed"
RECEIVED_DATE_UNPARSED = "received_date_unparsed"
RECEIVED_DATE_NO_ZONE = "received_date_no_zone"
RECEIVED_DATE_INVALID_ZONE = "received_date_invalid_zone"
RECEIVED_DATE_UNKNOWN_ZONE = "received_date_unknown_zone"
RECEIVED_DATE_WEEKDAY_MISMATCH = "received_date_weekday_mismatch"
RECEIVED_FROM_IP_NONSTANDARD = "received_from_ip_nonstandard"
RECEIVED_DATE_NONSTANDARD = "received_date_nonstandard"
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
# A comment that names the negotiated protocol or cipher: Gmail and sendmail
# "version=TLS1_3 cipher=...", Exchange "version=TLS1_2, cipher=...", Postfix
# "using TLSv1.3 with cipher ...", Exim 3 "TLSv1:DES-CBC3-SHA:168" (protocol:cipher:bits).
_TLS_COMMENT_RE = re.compile(
    r"\bversion=(?:TLS|SSL)|\busing\s+(?:TLS|SSL)v?\d|\bcipher="
    r"|\b(?:TLS|SSL)v?\d[\d._]*:[A-Za-z0-9_-]+|\bTLS-CIPHER:\s*(?!<none>)[A-Za-z0-9]",
    re.IGNORECASE,
)
# A comment that states that no TLS cipher was negotiated: "TLS-CIPHER: <none>".
_NO_TLS_COMMENT_RE = re.compile(r"\bTLS-CIPHER:\s*<none>", re.IGNORECASE)

_ISO_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?"
    r"(?:\s*([+-])(\d{2}):?(\d{2}))?(?:\s+([A-Za-z]{1,5}))?$"
)
_US_RE = re.compile(r"^(\d{1,2})/(\d{1,2})/(\d{4}) (\d{1,2}):(\d{2}):(\d{2})$")
# Fractional seconds in an otherwise RFC 5322 date: "Mon, 23 Dec 2024 02:56:45.719 +0000".
_FRACTION_RE = re.compile(r"(\d{1,2}:\d{2}:\d{2})\.(\d+)")
_UTC_NAMES = frozenset({"UT", "UTC", "GMT", "Z"})
# The year of an RFC 5322 date when it has 2 or 3 digits: "[Wed,] 27 Jun 99 04:11 GMT".
_SHORT_YEAR_RE = re.compile(r"^\s*(?:[A-Za-z]+\s*,?\s*)?\d{1,2}\s+[A-Za-z]+\s+(\d{2,3})\s")
# The token that follows the time of day, where RFC 5322 puts the zone. In the asctime layout
# ("Fri Feb 07 10:18:12 2003 -0800") a 4-digit year follows the time and the zone follows the
# year.
_ZONE_TOKEN_RE = re.compile(r"\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:\s+\d{4}(?=\s|$))?(?:\s+(\S+))?")
_NUMERIC_ZONE_RE = re.compile(r"^[+-]\d{4}$")
_ALPHA_ZONE_RE = re.compile(r"^[A-Za-z]+$")
# RFC 5322 section 3.3 date-time, including the obsolete forms of section 4.3 (2- and 3-digit
# years, an omitted day of week or seconds, military and North American zone names), matched
# against the value after comments are removed and whitespace is collapsed.
_RFC5322_DATE_RE = re.compile(
    r"^(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s*,\s*)?\d{1,2}\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{2,}\s+"
    r"\d{2}\s*:\s*\d{2}(?:\s*:\s*\d{2})?\s+"
    r"(?:[+-]\d{4}|UT|GMT|EST|EDT|CST|CDT|MST|MDT|PST|PDT|[A-IK-Z])$",
    re.IGNORECASE,
)


# Non-RFC forms with 1 meaning, rewritten to RFC 5322 form before parsing: a 12-hour time
# ("2:00:11 PM") and an offset written with a colon ("-08:00").
_AMPM_RE = re.compile(r"\b(\d{1,2})(:\d{2}(?::\d{2})?)\s*([AaPp][Mm])\b")
_COLON_OFFSET_RE = re.compile(r"(\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?\s+[+-]\d{2}):(\d{2})(?=\s|$)")


def _ampm(m: re.Match[str]) -> str:
    hour = int(m.group(1))
    if not 1 <= hour <= 12:
        return m.group(0)  # not a 12-hour time; left for the parser to reject
    hour = hour % 12 + (12 if m.group(3).lower() == "pm" else 0)
    return f"{hour:02d}{m.group(2)}"


def normalize_date_text(text: str) -> str:
    """Rewrite a 12-hour time and a colon offset to RFC 5322 form; other text is unchanged.

    ``text`` has its comments removed. Both forms are not RFC 5322 syntax, so a date that
    contains them is also flagged ``received_date_nonstandard`` (``is_rfc5322_date`` reads the
    text before this rewrite).
    """
    return _COLON_OFFSET_RE.sub(r"\1\2", _AMPM_RE.sub(_ampm, text))


def zone_kind(text: str) -> str:
    """Classify the zone of a date: ``offset``, ``name``, ``invalid``, or ``none``.

    ``offset`` is RFC 5322 ``(+/-)4DIGIT``; ``name`` is an alphabetic zone, known or not;
    ``invalid`` is any other token after the time of day (``+5``, ``+530``, ``-+5``,
    ``+0200;``); ``none`` means no token follows the time of day. ``text`` has its comments
    removed.
    """
    m = _ZONE_TOKEN_RE.search(text)
    if m is None or m.group(1) is None:
        return "none"
    token = m.group(1)
    if _NUMERIC_ZONE_RE.match(token):
        return "offset"
    if _ALPHA_ZONE_RE.match(token):
        return "name"
    return "invalid"


_WEEKDAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")
# The weekday and the calendar date as written: RFC 5322 "Thu, 22 Aug 2002" and the asctime
# layout "Thu Aug 22 23:36:23 2002".
_RFC_DAY_DATE_RE = re.compile(
    r"^\s*([A-Za-z]{3})[A-Za-z]*\s*,\s*(\d{1,2})\s+([A-Za-z]{3})[A-Za-z]*\s+(\d{2,})\s"
)
_ASCTIME_DAY_DATE_RE = re.compile(
    r"^\s*([A-Za-z]{3})\s+([A-Za-z]{3})\s+(\d{1,2})\s+\d{1,2}:\d{2}(?::\d{2})?\s+(\d{4})\b"
)


def _rfc_year(digits: str) -> int:
    """RFC 5322 section 4.3: a 2-digit year 00-49 is 20yy and 50-99 is 19yy; 3 digits add 1900."""
    year = int(digits)
    if len(digits) == 2:
        return year + (2000 if year < 50 else 1900)
    if len(digits) == 3:
        return year + 1900
    return year


def weekday_contradicts(text: str) -> bool:
    """True when ``text`` (comments removed) names a weekday that is not the weekday of its date.

    RFC 5322 section 3.3 requires the day-of-week, when present, to be the day implied by the
    date. The weekday of the date as written (in the date's own zone, before conversion to UTC)
    is compared; a date that names no weekday or has an invalid calendar date is not compared.
    """
    if (m := _RFC_DAY_DATE_RE.match(text)) is not None:
        day_name, day, month, year = m.group(1), m.group(2), m.group(3), m.group(4)
    elif (m := _ASCTIME_DAY_DATE_RE.match(text)) is not None:
        day_name, month, day, year = m.group(1), m.group(2), m.group(3), m.group(4)
    else:
        return False
    day_name, month = day_name.lower(), month.lower()
    if day_name not in _WEEKDAYS or month not in _MONTHS:
        return False
    try:
        actual = date(_rfc_year(year), _MONTHS.index(month) + 1, int(day)).weekday()
    except ValueError:
        return False
    return _WEEKDAYS[actual] != day_name


def is_rfc5322_date(text: str) -> bool:
    """True when ``text`` (comments removed) is RFC 5322 date-time syntax, obsolete forms included."""
    return _RFC5322_DATE_RE.match(" ".join(text.split())) is not None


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
    """Return ``word`` without a trailing dot when it is a host name.

    ``unknown`` is returned as written: Postfix and qmail write it in the rDNS position when the
    reverse lookup found no name, which is a stated result, not an absent value.
    """
    if not _HOSTNAME_RE.match(word) or _ip(word) is not None:
        return None
    return word.rstrip(".")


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


def tls_state(with_value: str | None, raw: str) -> tuple[bool | None, str | None]:
    """``(tls, evidence)``: whether the header states TLS, and the text that states it.

    TLS is stated by an RFC 3848 / RFC 6531 TLS protocol type or ``HTTPS`` as the ``with`` value
    (evidence ``with ESMTPS``), a ``/TLS`` component in the ``with`` value (evidence ``with``
    plus the value), or a comment that names the negotiated protocol or cipher with
    ``version=TLS…``/``version=SSL…``, ``using TLS…``/``using SSL…``, ``cipher=``,
    ``TLSv1:CIPHER``, or ``TLS-CIPHER: NAME`` (the comment is the evidence). The absence of TLS
    is stated only by a comment with ``TLS-CIPHER: <none>``.

    Returns ``(True, …)`` for a statement of TLS, ``(False, …)`` for a statement of no TLS,
    ``(None, None)`` when the header states neither, and ``(None, both statements)`` when it
    states both, which is a contradiction.
    """
    positive: str | None = None
    negative: str | None = None
    if with_value:
        word = _first_word(with_value)
        if word and _TLS_PROTO_RE.match(word):
            positive = f"with {word}"
        elif _TLS_WITH_RE.search(strip_comments(with_value)):
            positive = f"with {strip_comments(with_value)}"
    for comment in extract_comments(raw):
        if negative is None and _NO_TLS_COMMENT_RE.search(comment):
            negative = f"({comment})"
        elif positive is None and _TLS_COMMENT_RE.search(comment):
            positive = f"({comment})"
    if positive is not None and negative is not None:
        return None, f"{positive}; {negative}"
    if positive is not None:
        return True, positive
    if negative is not None:
        return False, negative
    return None, None


def _tz(sign: str, hh: str, mm: str) -> timezone:
    delta = timedelta(hours=int(hh), minutes=int(mm))
    return timezone(-delta if sign == "-" else delta)


def _parse_rfc5322(text: str) -> datetime | None:
    """``parsedate_to_datetime``, corrected for RFC 5322 ``-0000`` and 2- and 3-digit years.

    ``-0000`` (UTC, no local zone) is returned as UTC. ``email.utils`` maps a 2-digit year 00–68
    to 20yy and 69–99 to 19yy, and keeps a 3-digit year as is. RFC 5322 section 4.3 maps 00–49 to
    20yy, 50–99 to 19yy, and a 3-digit year to 1900 + the value, so the year is corrected for
    50–68 and for 3 digits.
    """
    try:
        dt = parsedate_to_datetime(text)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if dt.tzinfo is None and re.search(r"-0000\b", text):
        dt = dt.replace(tzinfo=UTC)
    if (m := _SHORT_YEAR_RE.match(text)) is not None:
        year = _rfc_year(m.group(1))
        try:
            dt = dt.replace(year=year)
        except ValueError:  # 29 February in a year that is not a leap year
            return None
    return dt


def _apply_zone_rules(dt: datetime, text: str) -> datetime:
    """Remove an offset that the date does not state.

    ``email.utils`` reads an invalid numeric zone such as ``+5`` as an offset of 5 minutes; the
    offset is removed and the wall-clock time is kept. An alphabetic zone that ``email.utils``
    does not know (the military letters other than ``Z``, or ``ZZZZ``) is left without an
    offset: RFC 5322 section 4.3 treats such a zone as ``-0000`` because its meaning is not
    known, so the sender's offset is unknown and no instant is assumed.
    """
    if zone_kind(normalize_date_text(text)) == "invalid":
        return dt.replace(tzinfo=None)
    return dt


def parse_date(text: str) -> datetime | None:
    """Parse a header date with the fallback chain described in the module docstring.

    Returns an aware datetime in the original offset, a naive datetime when the text has no
    zone, or None. RFC 5322 ``-0000`` (UTC with no local-zone information) returns UTC.
    """
    text = normalize_date_text(strip_comments(unfold(text)))
    if not text:
        return None
    dt = _parse_rfc5322(text)
    if dt is not None:
        return _apply_zone_rules(dt, text)
    if (m := _FRACTION_RE.search(text)) is not None:
        dt = _parse_rfc5322(text[: m.start()] + m.group(1) + text[m.end() :])
        if dt is not None:
            dt = dt.replace(microsecond=int(m.group(2)[:6].ljust(6, "0")))
            return _apply_zone_rules(dt, text)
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
    """The text after the last ``;`` outside comments and quoted strings of an unparsed header,
    where RFC 5321 section 4.4 puts the date."""
    segments = split_top_level(raw, ";")
    if len(segments) < 2:
        return None
    tail = segments[-1].strip()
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
        hop.tls, hop.tls_evidence = tls_state(None, unfolded_raw)
    else:
        from_value = _str(entry, "from")
        if from_value:
            hop.from_helo, hop.from_rdns, hop.from_ip = parse_from_clause(from_value)
            hop.from_comments = extract_comments(from_value)
            if hop.from_ip is None and any(find_ips(from_value)):
                # An IP in a position RFC 5321 does not define for the connecting address
                # ("from host [ip]" outside the TCP-info comment, "(ip:port)").
                hop.parse_errors.append(RECEIVED_FROM_IP_NONSTANDARD)
        hop.by_host = _first_word(_str(entry, "by"))
        with_value = _str(entry, "with")
        hop.with_proto = (strip_comments(with_value) or None) if with_value else None
        hop.tls, hop.tls_evidence = tls_state(with_value, unfolded_raw)
        id_value = _str(entry, "id")
        hop.id = (strip_comments(id_value) or None) if id_value else None
        hop.for_addr = _for_addr(_str(entry, "for"))
        hop.timestamp_raw = _str(entry, "date")
        date_utc = entry.get("date_utc")
        stripped = strip_comments(unfold(hop.timestamp_raw)) if hop.timestamp_raw else ""
        # mail-parser's date_utc applies the email.utils offset for an invalid zone, gives no
        # offset for a zone name, and misreads a 12-hour time and a colon offset; parse_date
        # handles all 4, so date_utc is used only for an RFC offset or no zone in unchanged text.
        rfc_form = normalize_date_text(stripped) == stripped
        if date_utc and rfc_form and zone_kind(stripped) in ("offset", "none"):
            hop.timestamp = datetime.fromisoformat(str(date_utc))
        elif hop.timestamp_raw is not None:
            hop.timestamp = parse_date(hop.timestamp_raw)

    if hop.timestamp is not None and hop.timestamp.tzinfo is not None:
        hop.timestamp = hop.timestamp.astimezone(UTC)
    if hop.timestamp_raw is not None:
        text = strip_comments(unfold(hop.timestamp_raw))
        if hop.timestamp is None:
            hop.parse_errors.append(RECEIVED_DATE_UNPARSED)
        else:
            if hop.timestamp.tzinfo is None:
                hop.parse_errors.append(
                    {
                        "invalid": RECEIVED_DATE_INVALID_ZONE,
                        "name": RECEIVED_DATE_UNKNOWN_ZONE,
                    }.get(zone_kind(normalize_date_text(text)), RECEIVED_DATE_NO_ZONE)
                )
            if not is_rfc5322_date(text):
                hop.parse_errors.append(RECEIVED_DATE_NONSTANDARD)
            if weekday_contradicts(text):
                hop.parse_errors.append(RECEIVED_DATE_WEEKDAY_MISMATCH)
    return hop


def _usable(hop: Hop) -> bool:
    """True when the hop's timestamp states an instant: aware and not contradicted by its weekday."""
    return (
        hop.timestamp is not None
        and hop.timestamp.tzinfo is not None
        and RECEIVED_DATE_WEEKDAY_MISMATCH not in hop.parse_errors
    )


def compute_delays(hops: Sequence[Hop]) -> None:
    """Set ``delay_s`` = this hop's timestamp minus the previous hop's, in seconds.

    Hop 1 and every hop where either timestamp is missing, naive, or contradicted by its weekday
    get None.
    """
    prev: Hop | None = None
    for hop in hops:
        hop.delay_s = None
        if prev is not None and _usable(prev) and _usable(hop):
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


def hops_from_parsed(
    parsed: MailParser, headers: Iterable[tuple[str, str]] | None = None
) -> list[Hop]:
    """Build hops from a parsed message.

    ``Hop.raw`` is taken from ``headers`` (the ``Report.headers_raw`` pairs), or from
    ``Message.raw_items()`` when ``headers`` is None; both keep every header byte (a byte
    0x80..0xFF as a lone surrogate). mail-parser's ``received_raw`` replaces such a byte with
    U+FFFD, so it is used only when the 2 lists differ in length.
    """
    if headers is None:
        headers = parsed.message.raw_items()
    raws = [str(v) for name, v in headers if name.strip().lower() == "received"]
    if len(raws) != len(parsed.received_raw):
        raws = list(parsed.received_raw)
    return build_hops(parsed.received, raws, parsed.received_header_defects)
