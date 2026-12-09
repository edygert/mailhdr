"""Parse 1 message into a ``Report``. Records header data only; determines no anomalies."""

from __future__ import annotations

from mailhdr._tokens import strip_comments, unfold
from mailhdr.addresses import addresses_from_headers
from mailhdr.auth import auth_from_headers, decode_header_text
from mailhdr.hops import hops_from_parsed
from mailhdr.artifacts import extract_artifacts
from mailhdr.loader import header_fields, parse_message
from mailhdr.model import Report, Subject


def message_ids(headers: list[tuple[str, str]]) -> list[str]:
    """The value of every ``Message-ID`` header, in file order, with comments removed."""
    out = []
    for name, value in headers:
        if name.strip().lower() == "message-id":
            if text := strip_comments(unfold(value)):
                out.append(text)
    return out


def subjects(headers: list[tuple[str, str]]) -> list[Subject]:
    """1 ``Subject`` per ``Subject`` header, in file order: the raw value and its decoded text.

    The decoded text starts at the first character after the leading whitespace of the field
    body, which is folding whitespace (RFC 5322 section 3.2.5) and not part of the text.
    """
    out = []
    for name, value in headers:
        if name.strip().lower() == "subject":
            decoded = decode_header_text(value)
            if decoded is not None:
                decoded = decoded.lstrip(" \t")
            out.append(Subject(raw=value, decoded=decoded))
    return out


def analyze(
    source: str,
    raw: bytes,
    mbox_from_line: str | None = None,
    mbox_offset: int | None = None,
) -> Report:
    """Parse the message bytes ``raw`` and build its ``Report``: hops, recorded auth results,
    addresses, artifacts.

    ``headers_raw`` holds the (name, value) pairs from ``loader.header_fields`` in file order,
    each value exactly as written after the colon. ``mbox_from_line`` and ``mbox_offset``
    identify the mbox separator of the message.
    """
    parsed = parse_message(raw)
    headers = header_fields(raw, parsed)
    hops = hops_from_parsed(parsed, headers)
    auth, dkim = auth_from_headers(headers)
    return Report(
        source=source,
        message_ids=message_ids(headers),
        subjects=subjects(headers),
        mbox_from_line=mbox_from_line,
        mbox_offset=mbox_offset,
        hops=hops,
        auth=auth,
        dkim=dkim,
        addresses=addresses_from_headers(headers),
        artifacts=extract_artifacts(headers, hops, auth, dkim),
        headers_raw=headers,
    )
