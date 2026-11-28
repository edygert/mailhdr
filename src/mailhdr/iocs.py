"""Indicator (IOC) extraction from the header block. No lookups of any kind are performed.

Indicator types
---------------
- ``ip``: IPv4 and IPv6 addresses found anywhere in a header value, validated with
  ``ipaddress.ip_address`` and classified by ``classify_ip``. The ``IPv6:`` prefix of an RFC 5321
  address literal is removed before matching.
- ``email``: addresses of the form ``local@domain`` with a dotted domain whose last label is
  alphabetic. Not taken from ``Message-ID``, ``In-Reply-To``, ``References``, ``Content-ID``, and
  ``Resent-Message-ID``, whose values are message identifiers, not mailboxes.
- ``url``: ``http``, ``https``, and ``ftp`` URLs. Trailing ``.,;:!?`` characters and an
  unbalanced trailing ``)`` or ``>`` are removed.
- ``hostname``: taken from structured positions only: the Received ``from`` HELO and rDNS names
  and the ``by`` host, the domain of each email address, the host of each URL, the right side of
  each message identifier, each DKIM-Signature ``d=``, and each recorded ``recorded_by`` host.
  Free-text hostname matching is not done because it matches tokens such as ``header.from`` and
  ``smtp.mailfrom`` in Authentication-Results.
- ``mailer``: the complete value of ``X-Mailer`` and ``User-Agent``.

Header order and deduplication
------------------------------
The client-address headers (``X-Originating-IP``, ``X-Sender-IP``, ``X-Client-IP``,
``X-Source-IP``, ``X-MS-Exchange-Organization-OriginalClientIPAddress``,
``X-MS-Exchange-CrossTenant-OriginalAttributedTenantConnectingIp``) and the mailer headers are
read first, then every header in file order. Indicators are deduplicated per message on
``(type, value)``, with IP addresses compared in ``ipaddress`` canonical form and email addresses
and hostnames compared case-insensitively. The kept ``Ioc`` has the ``source_header`` of the
first occurrence, so an address that is in a client-address header and in a Received header is
reported with the client-address header.

Values that contain RFC 2047 encoded words are scanned both as written and decoded.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from ipaddress import IPv4Network, IPv6Address, IPv6Network, ip_address
from urllib.parse import urlsplit

from mailhdr._tokens import unfold
from mailhdr.auth import decode_encoded_words
from mailhdr.model import AuthResult, DkimSig, Hop, IPAddress, Ioc, IpClass

IP = "ip"
EMAIL = "email"
URL = "url"
HOSTNAME = "hostname"
MAILER = "mailer"

CLIENT_IP_HEADERS = (
    "x-originating-ip",
    "x-sender-ip",
    "x-client-ip",
    "x-source-ip",
    "x-ms-exchange-organization-originalclientipaddress",
    "x-ms-exchange-crosstenant-originalattributedtenantconnectingip",
)
MAILER_HEADERS = ("x-mailer", "user-agent")
MESSAGE_ID_HEADERS = frozenset(
    {"message-id", "in-reply-to", "references", "content-id", "resent-message-id"}
)

# RFC 1918, RFC 6598 (shared address space, used by carrier-grade NAT), RFC 4193 (unique local).
_PRIVATE_NETS = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
    IPv4Network("100.64.0.0/10"),
    IPv6Network("fc00::/7"),
)
# RFC 5737, RFC 3849, RFC 9637.
_DOCUMENTATION_NETS = (
    IPv4Network("192.0.2.0/24"),
    IPv4Network("198.51.100.0/24"),
    IPv4Network("203.0.113.0/24"),
    IPv6Network("2001:db8::/32"),
    IPv6Network("3fff::/20"),
)

_IPV6_PREFIX_RE = re.compile(r"IPv6:", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\w)")
_IPV6_RE = re.compile(
    r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?:\d{1,3}\.){3}\d{1,3})?(?![\w:])"
)
_DOMAIN = r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}"
_EMAIL_RE = re.compile(r"(?<![\w.!#$%&'*+/=?^`{|}~-])[\w.!#$%&'*+/=?^`{|}~-]+@" + _DOMAIN + r"\b")
_HOSTNAME_RE = re.compile(r"^" + _DOMAIN + r"$")
_KEY_PREFIXES = frozenset(
    {"envelope-from", "envelope-sender", "identity", "mailfrom", "sender", "from", "helo"}
)
_URL_RE =re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.IGNORECASE)
_URL_TRAILING = ".,;:!?"
_MSGID_RE = re.compile(r"<[^<>@\s]+@([^<>\s]+)>")


def _in(addr: IPAddress, nets: tuple[IPv4Network | IPv6Network, ...]) -> bool:
    return any(addr.version == net.version and addr in net for net in nets)


def classify_ip(addr: IPAddress) -> IpClass:
    """Classify ``addr``. The first matching class in this order is returned:

    1. ``loopback``: ``is_loopback`` (127.0.0.0/8, ::1).
    2. ``link-local``: ``is_link_local`` (169.254.0.0/16, fe80::/10).
    3. ``private``: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, fc00::/7.
    4. ``documentation``: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32, 3fff::/20.
    5. ``reserved``: every other address for which ``is_global`` is False (for example 0.0.0.0/8,
       240.0.0.0/4, 198.18.0.0/15, multicast, and ``::``).
    6. ``global``: the rest.

    An IPv4-mapped IPv6 address (``::ffff:a.b.c.d``) is classified as its IPv4 address.
    """
    if isinstance(addr, IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_loopback:
        return IpClass.LOOPBACK
    if addr.is_link_local:
        return IpClass.LINK_LOCAL
    if _in(addr, _PRIVATE_NETS):
        return IpClass.PRIVATE
    if _in(addr, _DOCUMENTATION_NETS):
        return IpClass.DOCUMENTATION
    if not addr.is_global or addr.is_multicast:
        return IpClass.RESERVED
    return IpClass.GLOBAL


def _valid_ip(text: str) -> IPAddress | None:
    try:
        return ip_address(text)
    except ValueError:
        return None


def find_ips(text: str) -> Iterator[IPAddress]:
    """Yield every valid IPv4 and IPv6 address in ``text``, in order of appearance per family."""
    text = _IPV6_PREFIX_RE.sub(" ", text)
    for m in _IPV4_RE.finditer(text):
        if (addr := _valid_ip(m.group(0))) is not None:
            yield addr
    for m in _IPV6_RE.finditer(text):
        candidate = m.group(0)
        if not any(c not in ":" for c in candidate):
            continue
        if (addr := _valid_ip(candidate)) is not None and isinstance(addr, IPv6Address):
            yield addr


def find_emails(text: str) -> Iterator[str]:
    """Yield every email address in ``text``.

    ``=`` is valid in a local part (VERP ``list+a=example.com@...``, SRS ``SRS0=...@...``), so
    ``key=`` is removed only when ``key`` contains ``.`` (RFC 8601 ``ptype.property``, as in
    ``smtp.mailfrom=a@b``) or is a Received-SPF key (``envelope-from``, ``identity``, ...). An
    address whose local part is then empty (``header.i=@example.org``) is dropped.
    """
    for m in _EMAIL_RE.finditer(text):
        email = m.group(0)
        key, sep, rest = email.partition("=")
        if sep and "@" not in key and ("." in key or key.lower() in _KEY_PREFIXES):
            email = rest
        if not email.startswith("@"):
            yield email


def _trim_url(url: str) -> str:
    while url:
        last = url[-1]
        if last in _URL_TRAILING:
            url = url[:-1]
        elif last == ")" and url.count("(") < url.count(")"):
            url = url[:-1]
        elif last == ">":
            url = url[:-1]
        else:
            break
    return url


def find_urls(text: str) -> Iterator[str]:
    for m in _URL_RE.finditer(text):
        url = _trim_url(m.group(0))
        if "://" in url and url.split("://", 1)[1]:
            yield url


def url_host(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def hostname(text: str | None) -> str | None:
    """``text`` lowercased without a trailing dot, when it is a dotted host name; else None."""
    if not text:
        return None
    name = text.strip().rstrip(".").lower()
    return name if _HOSTNAME_RE.match(name) else None


class _Collector:
    def __init__(self) -> None:
        self.iocs: list[Ioc] = []
        self._seen: set[tuple[str, str]] = set()

    def add(self, type_: str, value: str, source: str, ip_class: IpClass | None = None) -> None:
        key = value.lower() if type_ in (EMAIL, HOSTNAME) else value
        if (type_, key) in self._seen:
            return
        self._seen.add((type_, key))
        self.iocs.append(Ioc(type=type_, value=value, source_header=source, ip_class=ip_class))

    def add_ip(self, addr: IPAddress, source: str) -> None:
        self.add(IP, str(addr), source, classify_ip(addr))

    def add_host(self, text: str | None, source: str) -> None:
        if (name := hostname(text)) is not None:
            self.add(HOSTNAME, name, source)

    def scan(self, name: str, value: str) -> None:
        texts = [unfold(value)]
        if (decoded := decode_encoded_words(value)) is not None:
            texts.append(decoded)
        is_msgid = name.lower() in MESSAGE_ID_HEADERS
        for text in texts:
            for addr in find_ips(text):
                self.add_ip(addr, name)
            for url in find_urls(text):
                self.add(URL, url, name)
                self.add_host(url_host(url), name)
            if is_msgid:
                for m in _MSGID_RE.finditer(text):
                    self.add_host(m.group(1), name)
            else:
                for email in find_emails(text):
                    self.add(EMAIL, email, name)
                    self.add_host(email.rsplit("@", 1)[1], name)


def extract_iocs(
    headers: Iterable[tuple[str, str]],
    hops: Iterable[Hop] = (),
    auth: Iterable[AuthResult] = (),
    dkim: Iterable[DkimSig] = (),
) -> list[Ioc]:
    """Extract deduplicated indicators from ``headers`` (name, raw value) and parsed results."""
    headers = list(headers)
    out = _Collector()
    explicit = CLIENT_IP_HEADERS + MAILER_HEADERS
    for wanted in explicit:
        for name, value in headers:
            if name.strip().lower() != wanted:
                continue
            if wanted in MAILER_HEADERS:
                if text := unfold(value).strip():
                    out.add(MAILER, text, name)
            else:
                out.scan(name, value)
    for name, value in headers:
        if name.strip().lower() not in explicit:
            out.scan(name, value)
    for hop in hops:
        out.add_host(hop.from_helo, "Received")
        out.add_host(hop.from_rdns, "Received")
        out.add_host(hop.by_host, "Received")
    for sig in dkim:
        out.add_host(sig.domain, "DKIM-Signature")
    for result in auth:
        out.add_host(result.recorded_by, result.source_header)
    return out.iocs
