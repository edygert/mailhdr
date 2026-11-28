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
    """Address class; ``mailhdr.iocs.classify_ip`` defines the ranges of each class.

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

    ``timestamp`` is in UTC when the header date carries a zone, and naive when it does not (for
    example ``MM/DD/YYYY HH:MM:SS``). ``timestamp_raw`` keeps the original date text, including
    its offset. ``delay_s`` is None when either this hop's or the previous hop's timestamp is
    missing or naive.
    """

    index: int
    raw: str
    from_helo: str | None = None
    from_rdns: str | None = None
    from_ip: IPAddress | None = None
    by_host: str | None = None
    with_proto: str | None = None
    tls: bool = False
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
    ``ARC-Authentication-Results``, ``ARC-Seal``, or ``Received-SPF``.
    """

    source_header: str
    method: str
    result: str
    raw: str
    recorded_by: str | None = None
    reason: str | None = None
    properties: dict[str, str] = field(default_factory=dict)
    arc_instance: int | None = None
    verified: bool = False


@dataclass
class DkimSig:
    """One parsed DKIM-Signature header. The signature is not verified."""

    raw: str
    tags: dict[str, str] = field(default_factory=dict)
    version: str | None = None
    algorithm: str | None = None
    canonicalization: str | None = None
    domain: str | None = None
    selector: str | None = None
    signed_at: datetime | None = None
    expires_at: datetime | None = None
    signed_headers: list[str] = field(default_factory=list)
    body_hash: str | None = None
    from_signed: bool = False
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
class Ioc:
    """One indicator extracted from the headers. ``ip_class`` is set only for ``type == "ip"``."""

    type: str
    value: str
    source_header: str
    ip_class: IpClass | None = None


@dataclass
class Report:
    """Parsed header data for one message."""

    source: str
    message_id: str | None = None
    hops: list[Hop] = field(default_factory=list)
    auth: list[AuthResult] = field(default_factory=list)
    dkim: list[DkimSig] = field(default_factory=list)
    addresses: list[Address] = field(default_factory=list)
    iocs: list[Ioc] = field(default_factory=list)
    headers_raw: list[tuple[str, str]] = field(default_factory=list)
