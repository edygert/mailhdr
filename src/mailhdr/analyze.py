"""Parse 1 message into a ``Report``. Records header data only; determines no anomalies."""

from __future__ import annotations

from mailparser import MailParser

from mailhdr._tokens import strip_comments, unfold
from mailhdr.addresses import addresses_from_headers
from mailhdr.auth import auth_from_headers, decode_header_text
from mailhdr.hops import hops_from_parsed
from mailhdr.artifacts import extract_artifacts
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
    """1 ``Subject`` per ``Subject`` header, in file order: the raw value and its decoded text."""
    return [
        Subject(raw=value, decoded=decode_header_text(value))
        for name, value in headers
        if name.strip().lower() == "subject"
    ]


def analyze(
    source: str,
    parsed: MailParser,
    mbox_from_line: str | None = None,
    mbox_offset: int | None = None,
) -> Report:
    """Build the ``Report`` for ``parsed``: hops, recorded auth results, addresses, artifacts.

    ``headers_raw`` holds the (name, raw value) pairs from ``Message.raw_items()`` in file order.
    ``mbox_from_line`` and ``mbox_offset`` identify the mbox separator of the message.
    """
    headers = [(name, str(value)) for name, value in parsed.message.raw_items()]
    hops = hops_from_parsed(parsed)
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
