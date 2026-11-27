"""Parsers for authentication results as recorded in the headers. Nothing is verified.

This module reads 5 header fields and performs no DNS lookup and no cryptographic check. Every
``AuthResult`` and ``DkimSig`` it returns has ``verified = False``. ``AuthResult.recorded_by``
names the host that wrote the result (the authserv-id), which is not necessarily trustworthy: any
relay, including the sender, can add these headers.

Header fields
-------------
- ``Authentication-Results`` (RFC 8601 section 2.2):
  ``authserv-id [version] ; method[/version]=result [reason=value] [ptype.property=value ...]``,
  with further results separated by ``;``. Comments ``(...)`` are ignored for parsing and kept in
  ``AuthResult.raw``. The no-result form ``authserv-id; none`` yields 0 results. A header whose
  first segment contains ``=`` has no authserv-id (Exchange Online writes this form) and its
  results get ``recorded_by = None``. Key=value pairs that are neither ``reason`` nor
  ``ptype.property`` (for example Exchange Online's ``action=none``) are kept in ``properties``.
- ``ARC-Authentication-Results`` (RFC 8617 section 4.1.1): ``i=N;`` followed by the
  Authentication-Results syntax. ``N`` is stored in ``arc_instance``.
- ``ARC-Seal`` (RFC 8617 section 4.1.3): a DKIM-style tag list. One ``AuthResult`` per header with
  ``method = "arc-seal"``, ``result`` = the ``cv=`` value, and the ``i``, ``a``, ``t``, ``d``, and
  ``s`` tags in ``properties``. ``recorded_by`` is the authserv-id of the
  ``ARC-Authentication-Results`` header with the same instance number, because RFC 8617 requires
  each ARC set to be added by 1 ADMD.
- ``Received-SPF`` (RFC 7208 section 9.1): ``result [(comment)] [key=value; ...]``. One
  ``AuthResult`` with ``method = "spf"``; the keys (``client-ip``, ``envelope-from``, ``helo``,
  ``receiver``, ``identity``, ``mechanism``, ``problem``, and any other key) are stored in
  ``properties`` with lowercased names. ``recorded_by`` is the ``receiver`` key. When it is absent,
  the host name before ``:`` at the start of the comment is used, the form RFC 7208 section 9.1
  shows in its examples (``(mybox.example.org: domain of ...)``).
- ``DKIM-Signature`` (RFC 6376 section 3.5): a tag list without comments. All tags are kept in
  ``DkimSig.tags``; whitespace is removed from the ``b``, ``bh``, and ``h`` values, where RFC 6376
  section 3.2 says folding whitespace is ignored. ``t=`` and ``x=`` are converted to UTC
  datetimes. ``from_signed`` is False when ``from`` is absent from ``h=``.

Method names, results, and property names are lowercased (RFC 8601 section 2.2 states they are
case-insensitive). Property values keep their case; a quoted-string value is unquoted.

RFC 2047 encoded words
----------------------
RFC 8601 does not permit encoded words in Authentication-Results, but 60 of the 500
phishing_pot corpus messages carry an Authentication-Results value that is entirely
``=?utf-8?B?...?=`` encoded words. When an ``Authentication-Results``,
``ARC-Authentication-Results``, or ``Received-SPF`` value contains an encoded word, it is decoded
with ``email.header.decode_header`` (undecodable bytes become U+FFFD) before parsing, and each
resulting ``AuthResult.raw`` holds the complete original (encoded) header value instead of 1
decoded segment, so that evidence is never decoded text.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from email.header import decode_header

from mailparser import MailParser

from mailhdr._tokens import extract_comments, split_top_level, strip_comments, unfold
from mailhdr.model import AuthResult, DkimSig

AUTHENTICATION_RESULTS = "Authentication-Results"
ARC_AUTHENTICATION_RESULTS = "ARC-Authentication-Results"
ARC_SEAL = "ARC-Seal"
RECEIVED_SPF = "Received-SPF"
DKIM_SIGNATURE = "DKIM-Signature"

ARC_SEAL_METHOD = "arc-seal"

# key = value, where value is a run of quoted strings and non-space, non-";" characters, so that
# smtp.mailfrom="first last"@example.com is 1 value.
_KV_RE = re.compile(
    r"""([A-Za-z0-9_.\-/]+)\s*=\s*((?:"(?:[^"\\]|\\.)*"|[^\s;"])*)""",
)
_QUOTED_PAIR_RE = re.compile(r"\\(.)")
_ARC_INSTANCE_RE = re.compile(r"^\s*i\s*=\s*(\d+)\s*$", re.IGNORECASE)
_COMMENT_HOST_RE = re.compile(r"^\s*([A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?)\.?:\s")
_WS_RE = re.compile(r"\s+")
_NO_WS_TAGS = frozenset({"b", "bh", "h"})
_ENCODED_WORD_RE = re.compile(r"=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=")


def decode_encoded_words(value: str) -> str | None:
    """Decode the RFC 2047 encoded words in ``value``; None when it contains none.

    Unknown charsets are decoded as UTF-8, and undecodable bytes become U+FFFD.
    """
    if _ENCODED_WORD_RE.search(value) is None:
        return None
    try:
        parts = decode_header(unfold(value))
    except Exception:  # email.errors.HeaderParseError and binascii.Error subclasses
        return None
    out: list[str] = []
    for part, charset in parts:
        if isinstance(part, str):
            out.append(part)
            continue
        try:
            # decode_header returns unencoded text as raw-unicode-escape bytes with charset None.
            out.append(part.decode(charset or "raw-unicode-escape", errors="replace"))
        except LookupError:
            out.append(part.decode("utf-8", errors="replace"))
    return "".join(out)


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return _QUOTED_PAIR_RE.sub(r"\1", value[1:-1])
    return value


def _pairs(text: str) -> list[tuple[str, str]]:
    """``(key, value)`` pairs in ``text`` (comments already removed), in order."""
    return [(m.group(1), _unquote(m.group(2))) for m in _KV_RE.finditer(text)]


def _resinfo(
    segment: str,
    source_header: str,
    recorded_by: str | None,
    arc_instance: int | None,
    raw: str | None = None,
) -> AuthResult | None:
    """Parse 1 ``method=result [reason=...] [ptype.property=...]`` segment.

    ``raw`` replaces the segment text in ``AuthResult.raw`` (used for RFC 2047-decoded headers).
    """
    pairs = _pairs(strip_comments(unfold(segment)))
    if not pairs:
        return None
    method, result = pairs[0]
    method = method.split("/", 1)[0].lower()
    if not method:
        return None
    ar = AuthResult(
        source_header=source_header,
        method=method,
        result=result.lower(),
        raw=segment.strip() if raw is None else raw,
        recorded_by=recorded_by,
        arc_instance=arc_instance,
    )
    for key, value in pairs[1:]:
        key = key.lower()
        if key == "reason" and ar.reason is None:
            ar.reason = value
        else:
            ar.properties.setdefault(key, value)
    return ar


def _split_authserv_id(segments: list[str]) -> tuple[str | None, list[str]]:
    """Return (authserv-id, result segments). A first segment containing ``=`` is a result."""
    first = strip_comments(unfold(segments[0]))
    if "=" in first:
        return None, segments
    words = first.split()
    return (_unquote(words[0]) if words else None), segments[1:]


def _split_arc_instance(value: str) -> tuple[int | None, str, str | None]:
    """Split an AAR value into (instance number, AR-syntax body, original value or None).

    The third item is the original value when RFC 2047 encoded words were decoded, else None.
    The instance number is None, and the body is the whole value, when there is no ``i=N;``.
    """
    raw: str | None = None
    if (decoded := decode_encoded_words(value)) is not None:
        raw = value.strip()
        value = decoded
    segments = split_top_level(value, ";")
    m = _ARC_INSTANCE_RE.match(strip_comments(unfold(segments[0])))
    if m is None:
        return None, value, raw
    body = value[len(segments[0]) + 1 :] if len(segments) > 1 else ""
    return int(m.group(1)), body, raw


def arc_authserv_id(value: str) -> tuple[int | None, str | None]:
    """Return (instance number, authserv-id) of an ``ARC-Authentication-Results`` value.

    The authserv-id is returned also when the header records no method results, as in
    ``i=1; mx.example.net``.
    """
    instance, body, _ = _split_arc_instance(value)
    authserv_id, _ = _split_authserv_id(split_top_level(body, ";"))
    return instance, authserv_id


def parse_authentication_results(
    value: str,
    source_header: str = AUTHENTICATION_RESULTS,
    arc_instance: int | None = None,
    raw: str | None = None,
) -> list[AuthResult]:
    """Parse an ``Authentication-Results`` value into 1 ``AuthResult`` per method result.

    ``raw``, when given, is stored as every result's ``AuthResult.raw``. When ``value`` contains
    RFC 2047 encoded words, it is decoded first and ``raw`` defaults to the original value.
    """
    if (decoded := decode_encoded_words(value)) is not None:
        raw = value.strip() if raw is None else raw
        value = decoded
    recorded_by, rest = _split_authserv_id(split_top_level(value, ";"))
    results: list[AuthResult] = []
    for segment in rest:
        if strip_comments(unfold(segment)).lower() == "none":
            continue
        ar = _resinfo(segment, source_header, recorded_by, arc_instance, raw)
        if ar is not None:
            results.append(ar)
    return results


def parse_arc_authentication_results(value: str) -> list[AuthResult]:
    """Parse an ``ARC-Authentication-Results`` value: ``i=N;`` then the AR syntax."""
    instance, body, raw = _split_arc_instance(value)
    return parse_authentication_results(body, ARC_AUTHENTICATION_RESULTS, instance, raw=raw)


def parse_tag_list(value: str) -> dict[str, str]:
    """Parse a DKIM-style ``tag=value; ...`` list (RFC 6376 section 3.2).

    Tag names are lowercased. The first occurrence of a duplicated tag is kept. Whitespace is
    removed from the ``b``, ``bh``, and ``h`` values and trimmed from the ends of other values.
    """
    tags: dict[str, str] = {}
    for segment in unfold(value).split(";"):
        name, sep, tag_value = segment.partition("=")
        name = name.strip().lower()
        if not sep or not name:
            continue
        tag_value = tag_value.strip()
        if name in _NO_WS_TAGS:
            tag_value = _WS_RE.sub("", tag_value)
        tags.setdefault(name, tag_value)
    return tags


def _int(text: str | None) -> int | None:
    if text is None:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def _epoch(text: str | None) -> datetime | None:
    seconds = _int(text)
    if seconds is None:
        return None
    try:
        return datetime.fromtimestamp(seconds, UTC)
    except (OverflowError, OSError, ValueError):
        return None


def parse_arc_seal(value: str) -> AuthResult | None:
    """Parse an ``ARC-Seal`` value. Returns None when it has no ``cv=`` tag."""
    tags = parse_tag_list(value)
    cv = tags.get("cv")
    if cv is None:
        return None
    return AuthResult(
        source_header=ARC_SEAL,
        method=ARC_SEAL_METHOD,
        result=cv.lower(),
        raw=value.strip(),
        properties={k: tags[k] for k in ("i", "a", "t", "d", "s") if k in tags},
        arc_instance=_int(tags.get("i")),
    )


def parse_received_spf(value: str) -> AuthResult | None:
    """Parse a ``Received-SPF`` value. Returns None when it has no result word."""
    decoded = decode_encoded_words(value)
    unfolded = unfold(value if decoded is None else decoded)
    outside = strip_comments(unfolded)
    words = outside.split(None, 1)
    if not words:
        return None
    result = words[0].lower()
    if "=" in result:
        return None
    ar = AuthResult(source_header=RECEIVED_SPF, method="spf", result=result, raw=value.strip())
    rest = words[1] if len(words) > 1 else ""
    for key, kv_value in _pairs(rest):
        ar.properties.setdefault(key.lower(), kv_value)
    ar.recorded_by = ar.properties.get("receiver")
    if ar.recorded_by is None:
        comments = extract_comments(unfolded)
        if comments and (m := _COMMENT_HOST_RE.match(comments[0])) is not None:
            ar.recorded_by = m.group(1)
    return ar


def parse_dkim_signature(value: str) -> DkimSig:
    """Parse a ``DKIM-Signature`` value. The signature is not verified."""
    tags = parse_tag_list(value)
    signed = [h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()]
    return DkimSig(
        raw=value.strip(),
        tags=tags,
        version=tags.get("v"),
        algorithm=tags.get("a"),
        canonicalization=tags.get("c"),
        domain=tags.get("d"),
        selector=tags.get("s"),
        signed_at=_epoch(tags.get("t")),
        expires_at=_epoch(tags.get("x")),
        signed_headers=signed,
        body_hash=tags.get("bh"),
        from_signed="from" in signed,
    )


def auth_from_headers(
    headers: Iterable[tuple[str, str]],
) -> tuple[list[AuthResult], list[DkimSig]]:
    """Parse every authentication header in ``headers`` (name, raw value), in file order."""
    results: list[AuthResult] = []
    dkim: list[DkimSig] = []
    seals: list[AuthResult] = []
    # Instance number -> authserv-id of the first AAR header with that instance number. Read from
    # the header itself, because an AAR such as "i=1; mx.example.net" yields no AuthResult.
    aar_ids: dict[int, str] = {}
    for name, value in headers:
        key = name.strip().lower()
        if key == "authentication-results":
            results.extend(parse_authentication_results(value))
        elif key == "arc-authentication-results":
            results.extend(parse_arc_authentication_results(value))
            instance, authserv_id = arc_authserv_id(value)
            if instance is not None and authserv_id is not None:
                aar_ids.setdefault(instance, authserv_id)
        elif key == "arc-seal":
            if (seal := parse_arc_seal(value)) is not None:
                seals.append(seal)
                results.append(seal)
        elif key == "received-spf":
            if (spf := parse_received_spf(value)) is not None:
                results.append(spf)
        elif key == "dkim-signature":
            dkim.append(parse_dkim_signature(value))
    for seal in seals:
        if seal.arc_instance is not None:
            seal.recorded_by = aar_ids.get(seal.arc_instance)
    return results, dkim


def auth_from_parsed(parsed: MailParser) -> tuple[list[AuthResult], list[DkimSig]]:
    """Parse the authentication headers of a parsed message from its raw header values."""
    return auth_from_headers(parsed.message.raw_items())
