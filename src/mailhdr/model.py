"""Data model shared by the parsers, analyzers, and output writers.

All classes are plain dataclasses so that ``dataclasses.asdict`` can serialize a ``Report``.
Raw header values are kept verbatim (``raw`` / ``headers_raw``) so that evidence is never derived
from mail-parser's NFC-normalized decoded view, which drops undecodable bytes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address

type IPAddress = IPv4Address | IPv6Address


class Severity(StrEnum):
    """Finding severity. Ordered from lowest to highest."""

    INFO = "info"
    WARN = "warn"
    HIGH = "high"

    @property
    def rank(self) -> int:
        """0 for info, 1 for warn, 2 for high; used to sort findings high to info."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {Severity.INFO: 0, Severity.WARN: 1, Severity.HIGH: 2}


class IpClass(StrEnum):
    """Address class assigned by ``ipaddress`` properties."""

    GLOBAL = "global"
    PRIVATE = "private"
    LOOPBACK = "loopback"
    LINK_LOCAL = "link-local"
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
class Finding:
    """One analysis result. ``evidence`` holds the raw header text the finding is based on."""

    severity: Severity
    code: str
    message: str
    evidence: str = ""


@dataclass
class Ioc:
    """One indicator extracted from the headers. ``ip_class`` is set only for ``type == "ip"``."""

    type: str
    value: str
    source_header: str
    ip_class: IpClass | None = None


@dataclass
class Report:
    """Analysis result for one message."""

    source: str
    message_id: str | None = None
    hops: list[Hop] = field(default_factory=list)
    auth: list[AuthResult] = field(default_factory=list)
    dkim: list[DkimSig] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    iocs: list[Ioc] = field(default_factory=list)
    headers_raw: list[tuple[str, str]] = field(default_factory=list)
