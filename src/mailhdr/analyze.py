"""Parse 1 message into a ``Report``. Records header data only; determines no anomalies."""

from __future__ import annotations

from mailparser import MailParser

from mailhdr.addresses import addresses_from_headers
from mailhdr.auth import auth_from_headers
from mailhdr.hops import hops_from_parsed
from mailhdr.iocs import extract_iocs
from mailhdr.model import Report


def analyze(source: str, parsed: MailParser) -> Report:
    """Build the ``Report`` for ``parsed``: hops, recorded auth results, addresses, and IOCs.

    ``headers_raw`` holds the (name, raw value) pairs from ``Message.raw_items()`` in file order.
    """
    headers = [(name, str(value)) for name, value in parsed.message.raw_items()]
    hops = hops_from_parsed(parsed)
    auth, dkim = auth_from_headers(headers)
    return Report(
        source=source,
        message_id=parsed.message_id or None,
        hops=hops,
        auth=auth,
        dkim=dkim,
        addresses=addresses_from_headers(headers),
        iocs=extract_iocs(headers, hops, auth, dkim),
        headers_raw=headers,
    )
