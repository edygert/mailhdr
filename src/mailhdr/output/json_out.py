"""JSON Lines output: 1 compact JSON object per ``Report``, 1 object per line.

Each ``Report`` is converted with ``dataclasses.asdict``. ``datetime`` values become ISO 8601
strings (``isoformat()``: an aware UTC timestamp ends in ``+00:00``; a naive timestamp, from a
date with no zone, has no offset). ``IPv4Address`` / ``IPv6Address`` values become their
``str()`` form. ``headers_raw`` (name, value) tuples become 2-element arrays.

Output is ASCII-only (``ensure_ascii=True``): every non-ASCII character is a ``\\uXXXX`` escape,
which keeps a surrogate-escaped undecodable byte (see ``mailhdr.output``) representable. The
object of 1 line contains no raw line break, because ``json.dumps`` escapes LF and CR in strings.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import asdict
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address
from typing import Any, TextIO

from mailhdr.model import Report


def _default(obj: Any) -> Any:
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, IPv4Address | IPv6Address):
        return str(obj)
    raise TypeError(f"{type(obj).__name__} is not JSON serializable")


def report_to_json(report: Report) -> str:
    """The compact JSON object for 1 report, without a trailing newline."""
    return json.dumps(asdict(report), default=_default, ensure_ascii=True)


def write_jsonl(reports: Iterable[Report], out: TextIO) -> None:
    """Write 1 JSON object per line."""
    for report in reports:
        out.write(report_to_json(report))
        out.write("\n")
