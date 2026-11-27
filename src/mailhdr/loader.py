"""Input loading: single messages (.eml / raw header text), mbox files, and stdin.

All input is read as bytes and never decoded here.

mbox splitting
--------------
The default ``strict`` splitter exists because some mbox writers (CommuniGate Pro, for example)
do not escape body lines that begin with ``From `` as ``>From ``. ``mailbox.mbox`` treats every
such line as a separator and produces bogus messages.

A ``From `` line is a separator in ``strict`` mode only when both conditions hold:

1. it is at offset 0 or directly follows an empty line, and
2. the next line matches an RFC 5322 header field name followed by a colon
   (``^[\\x21-\\x39\\x3b-\\x7e]+:``).

Any text after ``From `` is accepted on the separator line, including the CommuniGate Pro form
``From <>(flags-id) DD-MM-YYYY_HH:MM:SS_``. The empty line that precedes a separator, and a
final empty line at end of file, are mbox message delimiters and are removed from the message,
matching ``mailbox.mbox``.

The ``stdlib`` mode delegates to ``mailbox.mbox`` and is kept for comparison.
"""

from __future__ import annotations

import mailbox
import os
import re
import sys
import tempfile
from collections.abc import Iterator
from enum import StrEnum
from pathlib import Path

import mailparser
from mailparser import MailParser

STDIN = "-"

_HEADER_RE = re.compile(rb"[\x21-\x39\x3b-\x7e]+:")
_EMPTY_LINES = (b"\n", b"\r\n")


class MboxSplit(StrEnum):
    STRICT = "strict"
    STDLIB = "stdlib"


class LoaderError(Exception):
    """An input file could not be read."""


def _lines(data: bytes) -> list[bytes]:
    """Split on LF only, keeping line endings. A lone CR is not a line break, as in mailbox."""
    parts = data.split(b"\n")
    lines = [p + b"\n" for p in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


def _is_separator(lines: list[bytes], i: int) -> bool:
    return (
        lines[i].startswith(b"From ")
        and (i == 0 or lines[i - 1] in _EMPTY_LINES)
        and i + 1 < len(lines)
        and _HEADER_RE.match(lines[i + 1]) is not None
    )


def is_mbox(data: bytes) -> bool:
    """True when the first line is a ``From `` separator under the strict rule."""
    if not data.startswith(b"From "):
        return False
    return _is_separator(_lines(data[:65536]), 0)


def split_mbox_strict(data: bytes) -> Iterator[bytes]:
    """Yield the bytes of each message in ``data`` (separator lines excluded)."""
    lines = _lines(data)
    seps = [i for i in range(len(lines)) if _is_separator(lines, i)]
    for k, start in enumerate(seps):
        end = seps[k + 1] if k + 1 < len(seps) else len(lines)
        # Drop the empty delimiter line before the next separator, and the trailing empty line at
        # end of file, as mailbox.mbox does.
        if end > start + 1 and lines[end - 1] in _EMPTY_LINES:
            end -= 1
        yield b"".join(lines[start + 1 : end])


def split_mbox_stdlib(data: bytes, path: str | None = None) -> Iterator[bytes]:
    """Yield message bytes as ``mailbox.mbox`` splits them.

    ``mailbox.mbox`` needs a file path. When ``path`` is None (stdin), ``data`` is written to a
    temporary file that is deleted after iteration.
    """
    if path is not None:
        yield from _stdlib_messages(path)
        return
    fd, tmp = tempfile.mkstemp(suffix=".mbox")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        yield from _stdlib_messages(tmp)
    finally:
        os.unlink(tmp)


def _stdlib_messages(path: str) -> Iterator[bytes]:
    box = mailbox.mbox(path, create=False)
    try:
        for key in box.iterkeys():
            yield box.get_bytes(key)
    finally:
        box.close()


def _read(path: str) -> bytes:
    if path == STDIN:
        return sys.stdin.buffer.read()
    try:
        return Path(path).read_bytes()
    except OSError as exc:
        raise LoaderError(f"{path}: {exc.strerror or exc}") from exc


def iter_messages(
    path: str, mbox_split: MboxSplit | str = MboxSplit.STRICT
) -> Iterator[tuple[str, bytes]]:
    """Yield ``(source_id, raw_bytes)`` for every message in ``path``.

    ``path`` may be ``-`` for stdin. For an mbox the source ID is ``path#N`` with N starting at
    1; for a single message it is ``path``.
    """
    mode = MboxSplit(mbox_split)
    data = _read(path)
    if not is_mbox(data):
        yield path, data
        return
    if mode is MboxSplit.STRICT:
        messages = split_mbox_strict(data)
    else:
        messages = split_mbox_stdlib(data, None if path == STDIN else path)
    for n, raw in enumerate(messages, start=1):
        yield f"{path}#{n}", raw


def parse_message(raw: bytes) -> MailParser:
    """Parse one message with mail-parser."""
    return mailparser.parse_from_bytes(raw)


def iter_parsed(
    path: str, mbox_split: MboxSplit | str = MboxSplit.STRICT
) -> Iterator[tuple[str, bytes, MailParser]]:
    """Yield ``(source_id, raw_bytes, parsed)`` for every message in ``path``."""
    for source_id, raw in iter_messages(path, mbox_split):
        yield source_id, raw, parse_message(raw)
