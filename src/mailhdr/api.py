"""Library entry points: build ``Report`` objects from a file or from bytes.

Each function parses header data only and determines no anomalies. Reports are yielded 1 at a
time, so an mbox is never held in memory as a list of reports. An input that cannot be read
raises ``mailhdr.loader.LoaderError``.

These functions do not configure logging. mail-parser writes warnings through the
``mailparser`` logger; a caller that does not want them sets that logger's level.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Iterator

from mailhdr.analyze import analyze
from mailhdr.loader import (
    MboxSplit,
    MessageSource,
    iter_message_sources,
    iter_message_sources_from_bytes,
    parse_message,
)
from mailhdr.model import Report

BYTES_SOURCE = "<bytes>"


def _reports(sources: Iterable[MessageSource]) -> Iterator[Report]:
    for source in sources:
        yield analyze(
            source.source_id,
            parse_message(source.raw),
            source.mbox_from_line,
            source.mbox_offset,
        )


def analyze_bytes(raw: bytes, source: str = BYTES_SOURCE) -> Report:
    """The ``Report`` for 1 message (.eml content or raw header text) in ``raw``.

    ``raw`` is not checked for mbox format; use ``iter_reports_bytes`` for data that may be an
    mbox. ``source`` becomes ``Report.source``.
    """
    return analyze(source, parse_message(raw))


def iter_reports(
    path: str | os.PathLike[str], mbox_split: MboxSplit | str = MboxSplit.STRICT
) -> Iterator[Report]:
    """Yield 1 ``Report`` per message in the file ``path`` (``-`` reads stdin).

    An mbox is detected by its first line and split according to ``mbox_split``;
    ``Report.source`` is then ``path#N`` with N starting at 1. For a single message
    ``Report.source`` is ``path``. Raises ``LoaderError`` when ``path`` cannot be read.
    """
    return _reports(iter_message_sources(path, mbox_split))


def iter_reports_bytes(
    data: bytes, source: str = BYTES_SOURCE, mbox_split: MboxSplit | str = MboxSplit.STRICT
) -> Iterator[Report]:
    """Yield 1 ``Report`` per message in ``data``, detecting and splitting an mbox as
    ``iter_reports`` does. ``Report.source`` is ``source``, or ``source#N`` for an mbox."""
    return _reports(iter_message_sources_from_bytes(data, source, mbox_split))
