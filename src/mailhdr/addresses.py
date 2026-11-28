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

An address recorded with ``lenient = False`` is an RFC 5322 addr-spec (section 3.4.1, with the
obsolete local part of section 4.4 and the RFC 6532 UTF-8 atoms): ``is_addr_spec``. Strict mode
also returns entries that are not, for some values that hold no valid mailbox: ``('', 'John')``
for ``John Doe``, ``('something) <foo@bar.com>', 'Foo')`` for
``Foo Bar \\(something\\) <foo@bar.com>``, and ``Undisclosed Recipients@example.com`` (an unquoted
space in the local part). Such a value is passed to the fallback below.

Lenient fallback
----------------
Strict mode returns no mailbox for a malformed value (including a value with more than 1 group,
such as ``one: a@b.c; two: d@e.f;``), and the non-strict mode returns fragments
(``reply-[nu_24]@in2.getdrip.com`` becomes 5 entries). When strict mode returns no mailbox, or an
entry that is not an addr-spec, the value is split at each ``,`` and ``;`` outside quoted strings and
comments (``;`` as a list separator is a malformed form that Outlook writes:
``a@example.org; b@example.net``; ``;`` also ends a group). A leading group display name
(``one:``, ``"List 1":``) is removed from each segment, and the segment is read as:

1. ``display <addr>`` when, with comments removed, it ends in an angle-addr that contains ``@``
   (RFC 5322 section 3.4 ``name-addr``, accepting any display-name text, as in the unquoted
   ``security@example.com <service@example.com>``). A quoted display name is unquoted.
2. a bare address when it is 1 token with no whitespace and contains ``@``
   (``bounces+1-x@y=example.com@em.example.net``).

The fallback reads nothing from a value with an unclosed quoted string or comment, because the
boundaries of the display name and the address are then not clear. When a non-empty segment
yields no mailbox, no display name is recorded for any mailbox of the value, because that
segment may be part of a display name cut by an unquoted ``,``.

Mailboxes from the fallback have ``lenient = True``. A value from which neither strict mode nor
the fallback yields a mailbox (for example ``undisclosed-recipients:;`` or an empty value) yields
1 ``Address`` with ``address = None``, so that the presence of the header is recorded; ``raw``
keeps the value.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from email.utils import getaddresses

from mailhdr._tokens import is_terminated, split_top_level, strip_comments, unfold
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
_SEPARATOR_WSP_RE = re.compile(r"\s*([@.])\s*")
# RFC 5322 section 3.4.1 addr-spec, with the obs-local-part of section 4.4 (words joined by "."),
# and RFC 6532 UTF-8 (any code point from U+0080) in atoms. Comments and the whitespace around
# "@" and "." are removed before matching.
_ATEXT = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~\-\u0080-\U0010ffff]"
_WORD = rf'(?:{_ATEXT}+|"(?:[^"\\]|\\.)*")'
_ADDR_SPEC_RE = re.compile(
    rf"^{_WORD}(?:\.{_WORD})*@(?:{_ATEXT}+(?:\.{_ATEXT}+)*|\[[^\[\]\\]*\])$"
)


def _normalize_addr(addr: str) -> str:
    """Remove the whitespace around ``@`` and ``.`` of an unquoted addr-spec.

    CFWS there is not part of the address (RFC 5322 sections 3.2.3 and 3.4.1); getaddresses
    removes the comments but keeps the whitespace: ``<pete(his account)@silly .test>`` gives
    ``pete @silly .test``. Whitespace elsewhere (``Undisclosed Recipients@example.com``) is kept
    as written, and such a value is not an addr-spec.
    """
    return _SEPARATOR_WSP_RE.sub(r"\1", addr) if '"' not in addr else addr


def is_addr_spec(addr: str) -> bool:
    """True when ``addr`` is an RFC 5322 addr-spec (see ``_ADDR_SPEC_RE``)."""
    return _ADDR_SPEC_RE.match(_normalize_addr(addr)) is not None
# A group display name at the start of a segment: a quoted string, or text without the
# characters that occur in a mailbox (``"``, ``<``, ``>``, ``@``), followed by ``:``.
_GROUP_PREFIX_RE = re.compile(r'^\s*(?:"(?:[^"\\]|\\.)*"|[^"<>@:]*):(.*)$', re.DOTALL)


def _address(
    header: str, raw: str, display: str, addr: str | None, lenient: bool = False
) -> Address:
    if addr:
        addr = _normalize_addr(addr)
    out = Address(header=header, raw=raw, address=addr, lenient=lenient)
    if display:
        out.display_name = decode_encoded_words(display) or display
    if addr and "@" in addr:
        out.local_part, out.domain = addr.rsplit("@", 1)
    return out


def _lenient(header: str, raw: str, value: str) -> list[Address]:
    if not is_terminated(value):
        # An unclosed quoted string or comment leaves no clear boundary between the display
        # name, the comment, and the address, so no mailbox is read from the value.
        return []
    out: list[Address] = []
    dropped = False
    segments = [s for part in split_top_level(value, ",") for s in split_top_level(part, ";")]
    for segment in segments:
        text = strip_comments(segment)
        if (g := _GROUP_PREFIX_RE.match(text)) is not None:
            text = g.group(1).strip()
        if (m := _ANGLE_ADDR_RE.match(text)) is not None:
            display = m.group(1).strip()
            if len(display) >= 2 and display[0] == display[-1] == '"':
                display = display[1:-1]
            out.append(_address(header, raw, display, m.group(2).strip(), lenient=True))
        elif text and "@" in text and not any(c.isspace() for c in text):
            out.append(_address(header, raw, "", text, lenient=True))
        elif text:
            dropped = True
    if dropped:
        # A segment without a mailbox may be part of a display name cut by an unquoted ","
        # ("Healthcare, Inc <a@example.com>"), so no display name is recorded.
        for address in out:
            address.display_name = None
    return out


def parse_address_header(header: str, raw: str) -> list[Address]:
    """Parse 1 address header value into 1 ``Address`` per mailbox."""
    value = unfold(raw)
    if header.strip().lower() == "return-path" and strip_comments(value) == "<>":
        return [Address(header=header, raw=raw, address="")]
    pairs = [(name, addr) for name, addr in getaddresses([value]) if name or addr]
    mailboxes = [(name, addr) for name, addr in pairs if is_addr_spec(addr)]
    if not pairs or len(mailboxes) < len(pairs):
        if lenient := _lenient(header, raw, value):
            return lenient
    if not mailboxes:
        return [Address(header=header, raw=raw)]
    return [_address(header, raw, name, addr) for name, addr in mailboxes]


def addresses_from_headers(headers: Iterable[tuple[str, str]]) -> list[Address]:
    """Parse every address header in ``headers`` (name, raw value), in file order."""
    out: list[Address] = []
    for name, value in headers:
        if name.strip().lower() in ADDRESS_HEADERS:
            out.extend(parse_address_header(name, value))
    return out
