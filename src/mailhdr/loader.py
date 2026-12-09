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
from email.policy import Compat32
from email.parser import BytesParser
from enum import StrEnum
from pathlib import Path
from typing import NamedTuple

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


class MboxMessage(NamedTuple):
    from_line: bytes  # the separator line, without its line ending
    offset: int  # byte offset of the separator line in the mbox data
    raw: bytes  # the message bytes, separator line excluded


def split_mbox_strict_lines(data: bytes) -> Iterator[MboxMessage]:
    """Yield each message in ``data`` with its separator line and the line's byte offset."""
    lines = _lines(data)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    seps = [i for i in range(len(lines)) if _is_separator(lines, i)]
    for k, start in enumerate(seps):
        end = seps[k + 1] if k + 1 < len(seps) else len(lines)
        # Drop the empty delimiter line before the next separator, and the trailing empty line at
        # end of file, as mailbox.mbox does.
        if end > start + 1 and lines[end - 1] in _EMPTY_LINES:
            end -= 1
        yield MboxMessage(
            lines[start].rstrip(b"\r\n"), offsets[start], b"".join(lines[start + 1 : end])
        )


def split_mbox_strict(data: bytes) -> Iterator[bytes]:
    """Yield the bytes of each message in ``data`` (separator lines excluded)."""
    for message in split_mbox_strict_lines(data):
        yield message.raw


def _stdlib_separators(data: bytes) -> list[tuple[bytes, int]]:
    """(line, offset) of every line that starts with ``From ``: the lines that ``mailbox.mbox``
    treats as separators."""
    out: list[tuple[bytes, int]] = []
    offset = 0
    for line in _lines(data):
        if line.startswith(b"From "):
            out.append((line.rstrip(b"\r\n"), offset))
        offset += len(line)
    return out


def split_mbox_stdlib(data: bytes, path: str | None = None) -> Iterator[bytes]:
    """Yield message bytes as ``mailbox.mbox`` splits them.

    ``mailbox.mbox`` needs a file path. When ``path`` is None (stdin or in-memory data),
    ``data`` is written to a temporary file that is deleted after iteration.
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


class MessageSource(NamedTuple):
    source_id: str
    raw: bytes
    mbox_from_line: str | None  # separator line as written (bytes 0x80..0xFF as surrogates)
    mbox_offset: int | None  # byte offset of the separator line in the input


def iter_message_sources_from_bytes(
    data: bytes,
    source_id: str,
    mbox_split: MboxSplit | str = MboxSplit.STRICT,
    mbox_path: str | None = None,
) -> Iterator[MessageSource]:
    """Yield a ``MessageSource`` for every message in ``data``.

    For an mbox the source ID is ``source_id#N`` with N starting at 1, and the separator line
    and its byte offset are recorded, so that each split can be checked against the input. For
    a single message the source ID is ``source_id``. ``mbox_path``, when given, is the file that
    ``data`` was read from; ``stdlib`` mode then opens that file with ``mailbox.mbox`` instead of
    writing ``data`` to a temporary file.
    """
    mode = MboxSplit(mbox_split)
    if not is_mbox(data):
        yield MessageSource(source_id, data, None, None)
        return
    if mode is MboxSplit.STRICT:
        parts = [(m.from_line, m.offset, m.raw) for m in split_mbox_strict_lines(data)]
    else:
        raws = list(split_mbox_stdlib(data, mbox_path))
        seps = _stdlib_separators(data)
        parts = [(line, offset, raw) for (line, offset), raw in zip(seps, raws, strict=True)]
    for n, (line, offset, raw) in enumerate(parts, start=1):
        yield MessageSource(
            f"{source_id}#{n}", raw, line.decode("ascii", "surrogateescape"), offset
        )


def iter_message_sources(
    path: str | os.PathLike[str], mbox_split: MboxSplit | str = MboxSplit.STRICT
) -> Iterator[MessageSource]:
    """Yield a ``MessageSource`` for every message in ``path``.

    ``path`` may be ``-`` for stdin. The source ID is ``os.fspath(path)``, suffixed with ``#N``
    for each message of an mbox (see ``iter_message_sources_from_bytes``). Raises
    ``LoaderError`` when ``path`` cannot be read or holds 0 bytes: a 0-byte input contains no
    message, so no report is made for it.
    """
    path = os.fspath(path)
    mode = MboxSplit(mbox_split)
    data = _read(path)
    if not data:
        raise LoaderError(f"{path}: empty input (0 bytes)")
    yield from iter_message_sources_from_bytes(
        data, path, mode, None if path == STDIN else path
    )


def iter_messages(
    path: str, mbox_split: MboxSplit | str = MboxSplit.STRICT
) -> Iterator[tuple[str, bytes]]:
    """Yield ``(source_id, raw_bytes)`` for every message in ``path`` (see
    ``iter_message_sources``)."""
    for source in iter_message_sources(path, mbox_split):
        yield source.source_id, source.raw


def parse_message(raw: bytes) -> MailParser:
    """Parse one message with mail-parser."""
    return mailparser.parse_from_bytes(raw)


def _strip_line_end(value: str) -> str:
    """``value`` without its final line terminator (CRLF, LF, or CR), if it has one."""
    if value.endswith("\r\n"):
        return value[:-2]
    if value.endswith(("\n", "\r")):
        return value[:-1]
    return value


class _VerbatimCompat32(Compat32):
    """``compat32`` with every header value kept as written.

    ``Compat32.header_source_parse`` removes the leading space, tab, CR, and LF characters of a
    value, and every trailing CR and LF. This policy removes only the line terminator that ends
    the field (RFC 5322 section 2.2: the field body is everything after the colon, up to the
    CRLF that ends the field). The header lines are split by the same ``email.feedparser`` code
    that mail-parser uses, so the fields correspond 1 to 1 to ``Message.raw_items()``.
    """

    def header_source_parse(self, sourcelines: list[str]) -> tuple[str, str]:
        name, value = sourcelines[0].split(":", 1)
        return name, _strip_line_end("".join((value, *sourcelines[1:])))


_VERBATIM = _VerbatimCompat32()


def header_fields(raw: bytes, parsed: MailParser) -> list[tuple[str, str]]:
    """The (name, value) pair of every header field of ``raw``, in file order, with each value
    exactly as written after the colon (leading whitespace and folds kept; the CRLF that ends the
    field removed). A byte 0x80..0xFF is a lone surrogate, as in ``Message.raw_items()``.

    The fields are checked against ``parsed.message.raw_items()``: the same names, and values
    that are equal after ``Compat32`` stripping. If any field differs, the ``raw_items()`` values
    are returned, so that ``header_index`` positions always refer to mail-parser's list.
    """
    stripped = [(name, str(value)) for name, value in parsed.message.raw_items()]
    verbatim = BytesParser(policy=_VERBATIM).parsebytes(raw, headersonly=True).raw_items()
    verbatim = [(name, str(value)) for name, value in verbatim]
    if len(verbatim) != len(stripped) or any(
        vn != sn or vv.lstrip(" \t\r\n").rstrip("\r\n") != sv
        for (vn, vv), (sn, sv) in zip(verbatim, stripped)
    ):
        return stripped
    return verbatim


def iter_parsed(
    path: str, mbox_split: MboxSplit | str = MboxSplit.STRICT
) -> Iterator[tuple[str, bytes, MailParser]]:
    """Yield ``(source_id, raw_bytes, parsed)`` for every message in ``path``."""
    for source_id, raw in iter_messages(path, mbox_split):
        yield source_id, raw, parse_message(raw)


def iter_parsed_sources(
    path: str, mbox_split: MboxSplit | str = MboxSplit.STRICT
) -> Iterator[tuple[MessageSource, MailParser]]:
    """Yield ``(MessageSource, parsed)`` for every message in ``path``."""
    for source in iter_message_sources(path, mbox_split):
        yield source, parse_message(source.raw)
