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
  The method version (``dkim/1``) is kept in ``method_version``. A value that is not RFC 8601
  syntax gives results with ``lenient = True`` (``is_rfc8601``).
- ``ARC-Authentication-Results`` (RFC 8617 section 4.1.1): ``i=N;`` followed by the
  Authentication-Results syntax. ``N`` is stored in ``arc_instance``.
- ``ARC-Seal`` (RFC 8617 section 4.1.3): a DKIM-style tag list. One ``AuthResult`` per header with
  ``method = "arc-seal"``, ``result`` = the ``cv=`` value, and the ``i``, ``a``, ``t``, ``d``, and
  ``s`` tags in ``properties``. ``recorded_by`` is None: the seal states its signing domain in
  ``d=`` and no authserv-id.
- ``Received-SPF`` (RFC 7208 section 9.1): ``result [(comment)] [key=value; ...]``. One
  ``AuthResult`` with ``method = "spf"``; the keys (``client-ip``, ``envelope-from``, ``helo``,
  ``receiver``, ``identity``, ``mechanism``, ``problem``, and any other key) are stored in
  ``properties`` with lowercased names. ``recorded_by`` is the ``receiver`` key, else None; the
  comment is free text and no host name is read from it.
- ``DKIM-Signature`` (RFC 6376 section 3.5): a tag list without comments. All tags are kept in
  ``DkimSig.tags``; whitespace is removed from the ``b``, ``bh``, and ``h`` values, where RFC 6376
  section 3.2 says folding whitespace is ignored. ``t=`` and ``x=`` are converted to UTC
  datetimes. ``from_signed`` is False when ``from`` is absent from ``h=``, and None when ``h=``
  is absent or ambiguous.

A key or tag that occurs more than once with different values is ambiguous: it is reported only
in ``duplicate_properties`` / ``duplicate_tags``, and the field derived from it is None. A
duplicated tag name makes an ARC-Seal or DKIM-Signature ``lenient`` (RFC 6376 section 3.2).

Method names, results, and property names are lowercased (RFC 8601 section 2.2 states they are
case-insensitive). Property values keep their case; a quoted-string value is unquoted.

RFC 2047 encoded words
----------------------
RFC 8601 does not permit encoded words in Authentication-Results, but 60 of the 500
phishing_pot corpus messages carry an Authentication-Results value that is entirely
``=?utf-8?B?...?=`` encoded words. When an ``Authentication-Results``,
``ARC-Authentication-Results``, or ``Received-SPF`` value contains an encoded word, it is decoded
with ``decode_encoded_words`` before parsing, and each resulting ``AuthResult.raw`` holds the
complete original (encoded) header value instead of 1 decoded segment, so that evidence is never
decoded text. An encoded word with an unknown charset, or with bytes that are not valid in its
charset, is kept as written; no character is substituted.
"""

from __future__ import annotations

import base64
import binascii
import quopri
import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import NamedTuple

from mailparser import MailParser

from mailhdr._tokens import is_terminated, split_top_level, strip_comments, unfold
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
_WS_RE = re.compile(r"\s+")
_NO_WS_TAGS = frozenset({"b", "bh", "h"})
_ENCODED_WORD_RE = re.compile(r"=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=")
_ENCODED_WORD_FULL_RE = re.compile(r"=\?([^?\s]+)\?([BbQq])\?([^?\s]*)\?=")

# RFC 8601 section 2.2 syntax, matched against a value after comments are removed and
# whitespace is collapsed to 1 space (so " ?" stands for optional CFWS).
_TOKEN = r'[^\x00-\x20\x7f()<>@,;:\\"/\[\]?=]+'  # RFC 2045 token
_QSTRING = r'"(?:[^"\\]|\\.)*"'
_VALUE = rf"(?:{_TOKEN}|{_QSTRING})"  # RFC 2045 value
_KEYWORD = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"  # RFC 5321 Keyword (ldh-str)
_DOT_ATOM = r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
_DOMAIN_NAME = rf"{_KEYWORD}(?:\.{_KEYWORD})+"  # RFC 6376 domain-name
_PVALUE = rf"(?:(?:(?:{_DOT_ATOM}|{_QSTRING})?@)?{_DOMAIN_NAME}|{_VALUE})"
_METHODSPEC = rf"{_KEYWORD}(?: ?/ ?\d+)? ?= ?{_KEYWORD}"
_REASONSPEC = rf"reason ?= ?{_VALUE}"
_PROPSPEC = rf"{_KEYWORD} ?\. ?{_KEYWORD} ?= ?{_PVALUE}"
_RESINFO = rf" ?; ?{_METHODSPEC}(?: {_REASONSPEC})?(?: {_PROPSPEC})*"
_AUTHSERV_ID_RE = re.compile(rf"^({_VALUE})(?: \d+)?$")
_RFC8601_RE = re.compile(
    rf"^{_VALUE}(?: \d+)?(?: ?; ?none|(?:{_RESINFO})+)$", re.IGNORECASE
)
# Whitespace that RFC 8601 permits around "/" in a method and around "." in a property
# (left after comment removal): "dkim / 1 = fail" becomes "dkim/1 = fail".
_METHOD_WSP_RE = re.compile(r"([A-Za-z0-9-]+) ?([/.]) ?([A-Za-z0-9-]+)(?= ?=)")
_QUOTED_RE = re.compile(r'"(?:[^"\\]|\\.)*"')


def is_rfc8601(value: str) -> bool:
    """True when ``value`` is RFC 8601 section 2.2 ``Authentication-Results`` syntax."""
    if _ENCODED_WORD_RE.search(value) or not is_terminated(value):
        return False
    return _RFC8601_RE.match(strip_comments(unfold(value))) is not None


def _join_method_wsp(text: str) -> str:
    """Remove the whitespace around ``/`` and ``.`` before ``=``, outside quoted strings."""
    out, pos = [], 0
    for m in _QUOTED_RE.finditer(text):
        out.append(_METHOD_WSP_RE.sub(r"\1\2\3", text[pos : m.start()]))
        out.append(m.group())
        pos = m.end()
    out.append(_METHOD_WSP_RE.sub(r"\1\2\3", text[pos:]))
    return "".join(out)


def _decode_word(m: re.Match[str]) -> str | None:
    """Decode 1 RFC 2047 encoded word; None when its charset is unknown or its bytes are not
    valid in that charset (no character is substituted)."""
    charset, encoding, text = m.group(1), m.group(2), m.group(3)
    charset = charset.split("*", 1)[0]  # RFC 2231 section 5 language suffix: "utf-8*en"
    try:
        if encoding in "Bb":
            data = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
        else:
            data = quopri.decodestring(text.encode("ascii"), header=True)
        return data.decode(charset)
    except (ValueError, LookupError, UnicodeError, binascii.Error):
        return None


def decode_encoded_words(value: str) -> str | None:
    """Decode the RFC 2047 encoded words in ``value``; None when it contains none.

    Each encoded word is decoded with its stated charset. A word whose charset is unknown, or
    whose bytes are not valid in that charset, is kept as written, so no character is
    substituted or guessed. Whitespace between 2 adjacent decoded words is removed (RFC 2047
    section 6.2). Text outside encoded words, including raw 8-bit bytes, is kept unchanged.
    """
    if _ENCODED_WORD_RE.search(value) is None:
        return None
    return _decode_words(value)[0]


def decode_header_text(value: str) -> str | None:
    """``value`` unfolded, with every RFC 2047 encoded word decoded; None when any encoded word
    does not decode (unknown charset, or bytes not valid in that charset).

    A value with no encoded word is returned unfolded and otherwise unchanged. Decoding follows
    ``decode_encoded_words``.
    """
    text, complete = _decode_words(value)
    return text if complete else None


def _decode_words(value: str) -> tuple[str, bool]:
    """``value`` unfolded with its encoded words decoded, and whether every encoded word
    decoded; a word that does not decode is kept as written."""
    value = unfold(value)
    out: list[str] = []
    pos = 0
    previous_decoded = False
    complete = True
    for m in _ENCODED_WORD_FULL_RE.finditer(value):
        between = value[pos : m.start()]
        decoded = _decode_word(m)
        if previous_decoded and decoded is not None and between.strip() == "":
            between = ""
        out.append(between)
        out.append(decoded if decoded is not None else m.group(0))
        previous_decoded = decoded is not None
        complete = complete and decoded is not None
        pos = m.end()
    out.append(value[pos:])
    return "".join(out), complete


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
    pairs = _pairs(_join_method_wsp(strip_comments(unfold(segment))))
    if not pairs:
        return None
    method, result = pairs[0]
    method, _, version = method.partition("/")
    method = method.lower()
    if not method:
        return None
    ar = AuthResult(
        source_header=source_header,
        method=method,
        result=result.lower(),
        raw=segment.strip() if raw is None else raw,
        recorded_by=recorded_by,
        method_version=version or None,
        arc_instance=arc_instance,
    )
    properties = _assign_pairs(pairs[1:], ar)
    ar.reason = properties.pop("reason", None)
    ar.properties = properties
    return ar


def _assign_pairs(pairs: Iterable[tuple[str, str]], ar: AuthResult) -> dict[str, str]:
    """Return ``{key: value}`` for ``pairs`` (keys lowercased).

    A key that occurs more than once with different values is ambiguous: it is left out of the
    result and all its values are stored in ``ar.duplicate_properties``.
    """
    values: dict[str, list[str]] = {}
    for key, value in pairs:
        values.setdefault(key.lower(), []).append(value)
    out: dict[str, str] = {}
    for key, found in values.items():
        if len(set(found)) > 1:
            ar.duplicate_properties[key] = found
        else:
            out[key] = found[0]
    return out


def _split_authserv_id(segments: list[str]) -> tuple[str | None, list[str]]:
    """Return (authserv-id, result segments). A first segment containing ``=`` is a result.

    The authserv-id is read when the first segment is an RFC 2045 ``value`` (a token or a quoted
    string) followed by an optional RFC 8601 version number, else it is None:
    ``Authentication-Results: lists.example.com`` (the field name written into the value) names
    no authserv-id in the RFC 8601 position.
    """
    first = strip_comments(unfold(segments[0]))
    if "=" in first:
        return None, segments
    if (m := _AUTHSERV_ID_RE.match(first)) is None:
        return None, segments[1:]
    return _unquote(m.group(1)), segments[1:]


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
    lenient = not is_rfc8601(value)
    if (decoded := decode_encoded_words(value)) is not None:
        raw = value.strip() if raw is None else raw
        value = decoded
    segments = split_top_level(value, ";")
    if (
        source_header == AUTHENTICATION_RESULTS
        and _ARC_INSTANCE_RE.match(strip_comments(unfold(segments[0]))) is not None
    ):
        # An "i=N" first segment, the ARC-Authentication-Results instance tag, has no meaning
        # that RFC 8601 defines for Authentication-Results. It is not a method result, the
        # value then has no authserv-id in the RFC 8601 position, and nothing is inferred from
        # the next segment.
        recorded_by: str | None = None
        rest = segments[1:]
    else:
        recorded_by, rest = _split_authserv_id(segments)
    results: list[AuthResult] = []
    for segment in rest:
        if strip_comments(unfold(segment)).lower() == "none":
            continue
        ar = _resinfo(segment, source_header, recorded_by, arc_instance, raw)
        if ar is not None:
            ar.lenient = lenient
            results.append(ar)
    return results


def parse_arc_authentication_results(value: str) -> list[AuthResult]:
    """Parse an ``ARC-Authentication-Results`` value: ``i=N;`` then the AR syntax."""
    instance, body, raw = _split_arc_instance(value)
    results = parse_authentication_results(body, ARC_AUTHENTICATION_RESULTS, instance, raw=raw)
    if raw is not None:  # the value held RFC 2047 encoded words, decoded before parsing
        for ar in results:
            ar.lenient = True
    return results


class TagList(NamedTuple):
    tags: dict[str, str]  # tags whose value is not ambiguous
    duplicate_tags: dict[str, list[str]]  # tags that occur more than once with different values
    has_duplicates: bool  # a tag name occurs more than once (RFC 6376 section 3.2: invalid)


def parse_tag_list(value: str) -> TagList:
    """Parse a DKIM-style ``tag=value; ...`` list (RFC 6376 section 3.2).

    Tag names are lowercased. Whitespace is removed from the ``b``, ``bh``, and ``h`` values and
    trimmed from the ends of other values. RFC 6376 section 3.2 makes a tag list with a
    duplicated tag name invalid; a tag whose occurrences have different values is ambiguous and
    is returned only in ``duplicate_tags``.
    """
    values: dict[str, list[str]] = {}
    for segment in unfold(value).split(";"):
        name, sep, tag_value = segment.partition("=")
        name = name.strip().lower()
        if not sep or not name:
            continue
        tag_value = tag_value.strip()
        if name in _NO_WS_TAGS:
            tag_value = _WS_RE.sub("", tag_value)
        values.setdefault(name, []).append(tag_value)
    tags = {name: found[0] for name, found in values.items() if len(set(found)) == 1}
    duplicates = {name: found for name, found in values.items() if len(set(found)) > 1}
    return TagList(tags, duplicates, any(len(found) > 1 for found in values.values()))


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
    """Parse an ``ARC-Seal`` value. Returns None when it has no ``cv=`` tag.

    ``recorded_by`` is None: the seal names its signing domain in ``d=`` (kept in
    ``properties``) and no authserv-id. ``result`` is None when ``cv=`` occurs with different
    values; ``lenient`` is True when any tag name occurs more than once.
    """
    parsed = parse_tag_list(value)
    tags = parsed.tags
    if "cv" not in tags and "cv" not in parsed.duplicate_tags:
        return None
    cv = tags.get("cv")
    return AuthResult(
        source_header=ARC_SEAL,
        method=ARC_SEAL_METHOD,
        result=cv.lower() if cv is not None else None,
        raw=value.strip(),
        properties={k: tags[k] for k in ("i", "a", "t", "d", "s") if k in tags},
        duplicate_properties=dict(parsed.duplicate_tags),
        arc_instance=_int(tags.get("i")),
        lenient=parsed.has_duplicates,
    )


def parse_received_spf(value: str) -> AuthResult | None:
    """Parse a ``Received-SPF`` value. Returns None when it has no result word.

    ``recorded_by`` is the ``receiver=`` key (RFC 7208 section 9.1), else None. The comment is
    free text that RFC 7208 does not structure, so no host name is read from it; it stays in
    ``raw``.
    """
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
    ar.properties = _assign_pairs(_pairs(rest), ar)
    ar.recorded_by = ar.properties.get("receiver")
    return ar


def parse_dkim_signature(value: str) -> DkimSig:
    """Parse a ``DKIM-Signature`` value. The signature is not verified.

    A field whose tag is absent or ambiguous (see ``parse_tag_list``) is None; ``from_signed`` is
    None when ``h=`` is absent or ambiguous.
    """
    parsed = parse_tag_list(value)
    tags = parsed.tags
    h_value = tags.get("h")
    signed = [h.strip().lower() for h in (h_value or "").split(":") if h.strip()]
    return DkimSig(
        raw=value.strip(),
        tags=tags,
        duplicate_tags=parsed.duplicate_tags,
        lenient=parsed.has_duplicates,
        version=tags.get("v"),
        algorithm=tags.get("a"),
        canonicalization=tags.get("c"),
        domain=tags.get("d"),
        selector=tags.get("s"),
        signed_at=_epoch(tags.get("t")),
        expires_at=_epoch(tags.get("x")),
        signed_headers=signed,
        body_hash=tags.get("bh"),
        from_signed=("from" in signed) if h_value is not None else None,
    )


def auth_from_headers(
    headers: Iterable[tuple[str, str]],
) -> tuple[list[AuthResult], list[DkimSig]]:
    """Parse every authentication header in ``headers`` (name, raw value), in file order."""
    results: list[AuthResult] = []
    dkim: list[DkimSig] = []
    for index, (name, value) in enumerate(headers):
        key = name.strip().lower()
        found: list[AuthResult] = []
        if key == "authentication-results":
            found = parse_authentication_results(value)
        elif key == "arc-authentication-results":
            found = parse_arc_authentication_results(value)
        elif key == "arc-seal":
            if (seal := parse_arc_seal(value)) is not None:
                found = [seal]
        elif key == "received-spf":
            if (spf := parse_received_spf(value)) is not None:
                found = [spf]
        elif key == "dkim-signature":
            sig = parse_dkim_signature(value)
            sig.header_index = index
            dkim.append(sig)
        for ar in found:
            ar.header_index = index
        results.extend(found)
    return results, dkim


def auth_from_parsed(parsed: MailParser) -> tuple[list[AuthResult], list[DkimSig]]:
    """Parse the authentication headers of a parsed message from its raw header values."""
    return auth_from_headers(parsed.message.raw_items())
