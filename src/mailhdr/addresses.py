"""Parser for the address header fields. Records the parsed mailboxes; makes no comparisons.

Header fields read, in file order:

- RFC 5322 section 3.6.2 originator fields: ``From``, ``Sender``, ``Reply-To``.
- RFC 5322 section 3.6.3 destination fields: ``To``, ``Cc``, ``Bcc``.
- RFC 5322 section 3.6.6 resent fields: ``Resent-From``, ``Resent-Sender``, ``Resent-To``,
  ``Resent-Cc``, ``Resent-Bcc``.
- RFC 5322 section 3.6.7 / RFC 5321 section 4.4 trace field: ``Return-Path``.

Each value is unfolded and split with ``email.utils.getaddresses`` (Python 3.12 strict mode).
Group syntax (``name: a@b, c@d;``) yields the group's mailboxes. Display names that contain
RFC 2047 encoded words are decoded with ``mailhdr.auth.decode_encoded_words``.

Lenient fallback
----------------
Strict mode returns no mailbox for a malformed value, and the non-strict mode returns fragments
(``reply-[nu_24]@in2.getdrip.com`` becomes 5 entries). When strict mode returns no mailbox, the
value is split at each ``,`` and ``;`` outside quoted strings and comments (``;`` as a list
separator is a malformed form that Outlook writes: ``a@example.org; b@example.net``), and each
segment is read as:

1. ``display <addr>`` when, with comments removed, it ends in an angle-addr that contains ``@``
   (RFC 5322 section 3.4 ``name-addr``, accepting any display-name text, as in the unquoted
   ``security@example.com <service@example.com>``). A quoted display name is unquoted.
2. a bare address when it is 1 token with no whitespace and contains ``@``
   (``bounces+1-x@y=example.com@em.example.net``).

Mailboxes from the fallback have ``lenient = True``. A value from which neither strict mode nor
the fallback yields a mailbox (for example ``undisclosed-recipients:;`` or an empty value) yields
1 ``Address`` with ``address = None``, so that the presence of the header is recorded; ``raw``
keeps the value.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from email.utils import getaddresses

from mailhdr._tokens import split_top_level, strip_comments, unfold
from mailhdr.auth import decode_encoded_words
from mailhdr.model import Address

ADDRESS_HEADERS = frozenset(
    {
        "from",
        "sender",
        "reply-to",
        "to",
        "cc",
        "bcc",
        "resent-from",
        "resent-sender",
        "resent-to",
        "resent-cc",
        "resent-bcc",
        "return-path",
    }
)


_ANGLE_ADDR_RE = re.compile(r"^(.*)<([^<>]*@[^<>]*)>$", re.DOTALL)


def _address(
    header: str, raw: str, display: str, addr: str | None, lenient: bool = False
) -> Address:
    out = Address(header=header, raw=raw, address=addr, lenient=lenient)
    if display:
        out.display_name = decode_encoded_words(display) or display
    if addr and "@" in addr:
        out.local_part, out.domain = addr.rsplit("@", 1)
    return out


def _lenient(header: str, raw: str, value: str) -> list[Address]:
    out: list[Address] = []
    segments = [s for part in split_top_level(value, ",") for s in split_top_level(part, ";")]
    for segment in segments:
        text = strip_comments(segment)
        if (m := _ANGLE_ADDR_RE.match(text)) is not None:
            display = m.group(1).strip()
            if len(display) >= 2 and display[0] == display[-1] == '"':
                display = display[1:-1]
            out.append(_address(header, raw, display, m.group(2).strip(), lenient=True))
        elif text and "@" in text and not any(c.isspace() for c in text):
            out.append(_address(header, raw, "", text, lenient=True))
    return out


def parse_address_header(header: str, raw: str) -> list[Address]:
    """Parse 1 address header value into 1 ``Address`` per mailbox."""
    value = unfold(raw)
    if header.strip().lower() == "return-path" and strip_comments(value) == "<>":
        return [Address(header=header, raw=raw, address="")]
    pairs = [(name, addr) for name, addr in getaddresses([value]) if name or addr]
    if not pairs:
        return _lenient(header, raw, value) or [Address(header=header, raw=raw)]
    return [_address(header, raw, name, addr or None) for name, addr in pairs]


def addresses_from_headers(headers: Iterable[tuple[str, str]]) -> list[Address]:
    """Parse every address header in ``headers`` (name, raw value), in file order."""
    out: list[Address] = []
    for name, value in headers:
        if name.strip().lower() in ADDRESS_HEADERS:
            out.extend(parse_address_header(name, value))
    return out
