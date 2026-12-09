"""Data model shared by the parsers and output writers.

All classes are plain dataclasses so that ``dataclasses.asdict`` can serialize a ``Report``.
Raw header values are kept verbatim (``raw`` / ``headers_raw``) so that evidence is never derived
from mail-parser's NFC-normalized decoded view, which drops undecodable bytes.

The model holds parsed header data only. It has no anomaly verdicts, scores, or severities;
determining anomalies from these fields is left to the consuming program.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address

type IPAddress = IPv4Address | IPv6Address


class IpClass(StrEnum):
    """Address class; ``mailhdr.artifacts.classify_ip`` defines the ranges of each class.

    ``DOCUMENTATION`` (RFC 5737, RFC 3849, RFC 9637) is separate from ``PRIVATE`` and
    ``RESERVED`` because ``ipaddress`` reports these ranges as ``is_private``, and the synthetic
    test fixtures use them in place of global addresses.
    """

    GLOBAL = "global"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link-local"
    DOCUMENTATION = "documentation"
    RESERVED = "reserved"


@dataclass
class Hop:
    """One Received header, in origin-first order (``index`` 1 is the oldest hop).

    ``raw`` is the header value exactly as in the message (the ``Report.headers_raw`` value).
    ``from_rdns`` is the value as written, including ``unknown`` (Postfix and qmail write it when
    the reverse lookup found no name). ``from_comments`` holds the comments of the ``from``
    clause as written (for example ``may be forged``). ``tls`` is True when the header states
    TLS, False when it states that no TLS was used (``TLS-CIPHER: <none>``), and None when it
    states neither or states both; ``tls_evidence`` holds the stating text.
    ``timestamp`` is in UTC when the header date states an offset or a known zone name, and
    naive (the wall-clock time as written) otherwise. ``timestamp_raw`` keeps the original date
    text. ``delay_s`` is None when either this hop's or the previous hop's timestamp is missing,
    naive, or contradicted by its weekday.
    """

    index: int
    raw: str
    from_helo: str | None = None
    from_rdns: str | None = None
    from_ip: IPAddress | None = None
    from_comments: list[str] = field(default_factory=list)
    by_host: str | None = None
    with_proto: str | None = None
    tls: bool | None = None
    tls_evidence: str | None = None
    id: str | None = None
    for_addr: str | None = None
    timestamp: datetime | None = None
    timestamp_raw: str | None = None
    delay_s: float | None = None
    parse_errors: list[str] = field(default_factory=list)


@dataclass
class AuthResult:
    """One recorded authentication result. Never verified by this tool.

    ``source_header`` is the header the result came from: ``Authentication-Results``,
    ``ARC-Authentication-Results``, ``ARC-Seal``, or ``Received-SPF``. ``lenient`` is True when
    the ``Authentication-Results`` or ``ARC-Authentication-Results`` value the result came from
    is not RFC 8601 section 2.2 syntax (see ``mailhdr.auth``); it is always False for
    ``ARC-Seal`` and ``Received-SPF``, whose syntax is not checked.

    ``method_version`` is the RFC 8601 method version (``dkim/1`` gives ``1``). A property key
    (or ``reason``) that occurs more than once with different values is ambiguous: it is left
    out of ``properties`` (or ``reason`` is None) and all its values are in
    ``duplicate_properties``. ``result`` is None when an ``ARC-Seal`` has more than 1 distinct
    ``cv=`` value. ``header_index`` is the 0-based position, in ``Report.headers_raw``, of the
    header the result came from; results with the same ``header_index`` came from 1 header.
    """

    source_header: str
    method: str
    result: str | None
    raw: str
    recorded_by: str | None = None
    method_version: str | None = None
    reason: str | None = None
    properties: dict[str, str] = field(default_factory=dict)
    duplicate_properties: dict[str, list[str]] = field(default_factory=dict)
    arc_instance: int | None = None
    lenient: bool = False
    header_index: int | None = None
    verified: bool = False


@dataclass
class DkimSig:
    """One parsed DKIM-Signature header. The signature is not verified.

    RFC 6376 section 3.2 makes a tag list with a duplicated tag name invalid. A tag that occurs
    more than once with different values is ambiguous: it is left out of ``tags``, all its
    values are in ``duplicate_tags``, and the field derived from it is None. ``lenient`` is True
    when any tag name occurs more than once. ``from_signed`` is None when ``h=`` is absent or
    ambiguous. ``header_index`` is the 0-based position of the header in ``Report.headers_raw``.
    """

    raw: str
    tags: dict[str, str] = field(default_factory=dict)
    duplicate_tags: dict[str, list[str]] = field(default_factory=dict)
    lenient: bool = False
    version: str | None = None
    algorithm: str | None = None
    canonicalization: str | None = None
    domain: str | None = None
    selector: str | None = None
    signed_at: datetime | None = None
    expires_at: datetime | None = None
    signed_headers: list[str] = field(default_factory=list)
    body_hash: str | None = None
    from_signed: bool | None = None
    header_index: int | None = None
    verified: bool = False


@dataclass
class Address:
    """One mailbox from an address header (RFC 5322 sections 3.6.2, 3.6.3, 3.6.6, 3.6.7).

    ``header`` is the field name as written and ``raw`` its complete raw value; a header with
    several mailboxes yields 1 ``Address`` per mailbox, each with the same ``raw``.
    ``display_name`` is RFC 2047-decoded. ``address`` is the addr-spec as
    ``email.utils.getaddresses`` returns it; it is ``""`` for the Return-Path null reverse-path
    ``<>`` (RFC 5321 section 4.5.5), and None when no mailbox could be parsed from the value.
    ``local_part`` and ``domain`` split ``address`` at its last ``@`` and keep their case.
    ``lenient`` is True when strict ``getaddresses`` rejected the value and the mailbox came from
    the fallback described in ``mailhdr.addresses``; the value is then not valid RFC 5322.
    """

    header: str
    raw: str
    display_name: str | None = None
    address: str | None = None
    local_part: str | None = None
    domain: str | None = None
    lenient: bool = False


@dataclass
class Subject:
    """1 ``Subject`` header, in file order.

    ``raw`` is the header value as written (the same string as in ``Report.headers_raw``).
    ``decoded`` is that value unfolded (RFC 5322 section 2.2.3), without its leading whitespace
    (folding whitespace, RFC 5322 section 3.2.5), with every RFC 2047 encoded
    word decoded with its stated charset; a value with no encoded word is only unfolded.
    ``decoded`` is None when an encoded word does not decode (its charset is unknown, or its
    bytes are not valid in that charset), because no complete decoded text exists; ``raw``
    keeps the value.
    """

    raw: str
    decoded: str | None


@dataclass
class QueryParam:
    """1 ``&``-separated field of a URL query component (RFC 3986 section 3.4), in URL order.

    ``name`` and ``value`` are as written: ``name`` is the text before the first ``=``, and
    ``value`` the text after it, or None when the field contains no ``=`` (``?flag``), which is
    distinct from an empty value (``?flag=``). ``name_decoded`` and ``value_decoded`` have each
    ``%XX`` sequence percent-decoded as UTF-8 (RFC 3986 section 2.1); a byte sequence that is not
    UTF-8 is decoded with ``surrogateescape``. ``+`` is left as written, because RFC 3986 gives
    it no meaning; only HTML form encoding (application/x-www-form-urlencoded) defines it as a
    space, and the URL does not state which encoding it uses.
    """

    name: str
    value: str | None
    name_decoded: str
    value_decoded: str | None


@dataclass
class Artifact:
    """One value extracted from the headers: an IP address, email address, hostname, URL, or
    mailer string. ``ip_class`` is set only for ``type == "ip"``.

    ``query_params`` is set only for ``type == "url"``: the fields of the URL's query component
    in URL order, including repeated names; an empty list when the URL has no query component
    or an empty one. It is None for other types.

    ``free_text`` is True for an ``ip`` that was found only by pattern in header text, where a
    dotted quad can also be a version number or an identifier (``Version 4.2.0.58``); it is
    False when at least 1 occurrence is in a position that states an IP address (a hop's
    ``from_ip``, an address literal ``[...]``, a client-address header, or a ``client-ip=``,
    ``smtp.remote-ip=``, or ``smtp.client-ip=`` value). It is always False for other types.
    """

    type: str
    value: str
    source_header: str
    ip_class: IpClass | None = None
    free_text: bool = False
    query_params: list[QueryParam] | None = None


@dataclass
class Report:
    """Parsed header data for one message.

    ``message_ids`` holds the value of every ``Message-ID`` header, in file order, with comments
    removed; more than 1 entry means the message identifier is ambiguous. ``subjects`` holds 1
    ``Subject`` per ``Subject`` header, in file order; more than 1 entry means the subject is
    ambiguous. ``mbox_from_line`` is the mbox separator line as written (without its line
    ending) and ``mbox_offset`` the byte offset of that line in the input; both are None for a
    single-message input. ``headers_raw`` holds the (name, value) pair of every header field, in
    file order, with the value exactly as written after the colon (leading whitespace and folds
    kept; the line terminator that ends the field removed).
    """

    source: str
    message_ids: list[str] = field(default_factory=list)
    subjects: list[Subject] = field(default_factory=list)
    mbox_from_line: str | None = None
    mbox_offset: int | None = None
    hops: list[Hop] = field(default_factory=list)
    auth: list[AuthResult] = field(default_factory=list)
    dkim: list[DkimSig] = field(default_factory=list)
    addresses: list[Address] = field(default_factory=list)
    artifacts: list[Artifact] = field(default_factory=list)
    headers_raw: list[tuple[str, str]] = field(default_factory=list)
