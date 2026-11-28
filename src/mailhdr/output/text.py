"""Terminal text report.

1 section per message, in this order: source and Message-ID, the hop table, the recorded
authentication results and DKIM signatures, the address table, and the IOC table. Columns are
left-aligned and padded to the longest value; no value is truncated. An empty value is shown as
``-``.

Header values are untrusted input. Before printing, ``sanitize`` replaces every character that
could change the terminal state or hide text with an escape sequence:

- raw 8-bit bytes are decoded as UTF-8 where valid, and each invalid byte becomes ``\\xNN``
  (see ``mailhdr.output``);
- a character of Unicode category Cc (C0 and C1 controls, including ESC, CR, LF, and TAB),
  Cf (format characters, including the bidirectional overrides U+202A..U+202E and U+2066..U+2069
  and zero-width characters), Cs, Co, Zl, or Zp becomes ``\\xNN`` (code point below U+0100),
  ``\\uNNNN``, or ``\\UNNNNNNNN``.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import TextIO

from mailhdr.model import Address, AuthResult, DkimSig, Hop, Report
from mailhdr.output import escape_undecodable

EMPTY = "-"
_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})


def _escape_char(ch: str) -> str:
    cp = ord(ch)
    if cp < 0x100:
        return f"\\x{cp:02x}"
    if cp < 0x10000:
        return f"\\u{cp:04x}"
    return f"\\U{cp:08x}"


def sanitize(value: str) -> str:
    """Escape undecodable bytes and control / format characters (see the module docstring)."""
    value = escape_undecodable(value)
    if value.isascii() and value.isprintable():
        return value
    return "".join(
        _escape_char(ch) if unicodedata.category(ch) in _ESCAPED_CATEGORIES else ch
        for ch in value
    )


def _s(value: object) -> str:
    if value is None or value == "":
        return EMPTY
    return sanitize(str(value))


def format_time(ts: datetime | None) -> str:
    """``YYYY-MM-DD HH:MM:SS[.ffffff]``; a naive timestamp gets the suffix `` (no zone)``."""
    if ts is None:
        return EMPTY
    text = ts.strftime("%Y-%m-%d %H:%M:%S")
    if ts.microsecond:
        text += f".{ts.microsecond:06d}"
    return text if ts.tzinfo is not None else f"{text} (no zone)"


def format_delay(delay_s: float | None) -> str:
    """Seconds with up to 6 decimal places and trailing zeros removed (``2``, ``0.25``)."""
    if delay_s is None:
        return EMPTY
    text = f"{delay_s:.6f}".rstrip("0").rstrip(".")
    return "0" if text == "-0" else text


def table(headers: Sequence[str], rows: Sequence[Sequence[str]], indent: str = "  ") -> list[str]:
    """Left-aligned columns separated by 2 spaces; trailing spaces removed."""
    widths = [len(h) for h in headers]
    for row in rows:
        widths = [max(w, len(c)) for w, c in zip(widths, row, strict=True)]
    lines = []
    for row in (headers, *rows):
        cells = [c.ljust(w) for c, w in zip(row, widths, strict=True)]
        lines.append((indent + "  ".join(cells)).rstrip())
    return lines


def _hop_lines(hops: Sequence[Hop]) -> list[str]:
    if not hops:
        return ["Hops: none (no Received header)"]
    rows = [
        [
            str(h.index),
            format_time(h.timestamp),
            format_delay(h.delay_s),
            _s(h.from_ip),
            _s(h.from_rdns),
            _s(h.by_host),
            _s(h.with_proto),
            EMPTY if h.tls is None else ("yes" if h.tls else "no"),
        ]
        for h in hops
    ]
    lines = [f"Hops: {len(hops)} (origin first; times in UTC; delay in seconds)"]
    lines += table(
        ["#", "Time (UTC)", "Delay", "From IP", "From rDNS", "By host", "Proto", "TLS"], rows
    )
    for h in hops:
        if h.parse_errors:
            lines.append(f"  hop {h.index} parse errors: {'; '.join(map(_s, h.parse_errors))}")
            if h.timestamp is None or h.timestamp.tzinfo is None:
                lines.append(f"  hop {h.index} date text: {_s(h.timestamp_raw)}")
    return lines


def _auth_details(r: AuthResult) -> str:
    parts = []
    if r.arc_instance is not None and "i" not in r.properties:
        parts.append(f"i={r.arc_instance}")
    if r.reason is not None:
        parts.append(f'reason="{r.reason}"')
    parts += [f"{k}={v}" for k, v in r.properties.items()]
    parts += [f"{k}=AMBIGUOUS[{' | '.join(v)}]" for k, v in r.duplicate_properties.items()]
    return " ".join(parts)


def _method(r: AuthResult) -> str:
    return f"{r.method}/{r.method_version}" if r.method_version else r.method


def _auth_lines(auth: Sequence[AuthResult]) -> list[str]:
    if not auth:
        return ["Authentication results: none recorded"]
    rows = [
        [
            _s(r.source_header),
            _s(r.recorded_by),
            _s(_method(r)),
            _s(r.result),
            "yes" if r.lenient else "no",
            _s(_auth_details(r)),
        ]
        for r in auth
    ]
    lines = [f"Authentication results: {len(auth)} (as recorded in the headers; not verified)"]
    lines += table(["Header", "Recorded by", "Method", "Result", "Lenient", "Details"], rows)
    return lines


def _dkim_lines(dkim: Sequence[DkimSig]) -> list[str]:
    if not dkim:
        return ["DKIM signatures: none"]
    rows = [
        [
            _s(d.domain),
            _s(d.selector),
            _s(d.algorithm),
            format_time(d.signed_at),
            format_time(d.expires_at),
            EMPTY if d.from_signed is None else ("yes" if d.from_signed else "no"),
            "yes" if d.lenient else "no",
            _s(":".join(d.signed_headers)),
        ]
        for d in dkim
    ]
    lines = [f"DKIM signatures: {len(dkim)} (not verified)"]
    lines += table(
        ["d=", "s=", "a=", "t= (UTC)", "x= (UTC)", "From signed", "Lenient", "h="], rows
    )
    for n, d in enumerate(dkim, start=1):
        for tag, values in d.duplicate_tags.items():
            lines.append(f"  signature {n} ambiguous tag {_s(tag)}=: {' | '.join(map(_s, values))}")
    return lines


def _address_cell(a: Address) -> str:
    if a.address is None:
        return f"(no mailbox) raw: {_s(a.raw)}"
    if a.address == "":
        return "<> (null reverse-path)"
    return _s(a.address)


def _address_lines(addresses: Sequence[Address]) -> list[str]:
    if not addresses:
        return ["Addresses: none"]
    rows = [
        [_s(a.header), _s(a.display_name), _address_cell(a), "yes" if a.lenient else "no"]
        for a in addresses
    ]
    lines = [f"Addresses: {len(addresses)}"]
    lines += table(["Header", "Display name", "Address", "Lenient"], rows)
    return lines


def _ioc_lines(report: Report) -> list[str]:
    if not report.iocs:
        return ["IOCs: none"]
    rows = [
        [
            _s(i.type),
            _s(i.value),
            _s(i.ip_class),
            ("yes" if i.free_text else "no") if i.type == "ip" else EMPTY,
            _s(i.source_header),
        ]
        for i in report.iocs
    ]
    lines = [f"IOCs: {len(report.iocs)}"]
    lines += table(["Type", "Value", "IP class", "Free text", "First header"], rows)
    return lines


def _header_lines(report: Report) -> list[str]:
    lines = [f"== {_s(report.source)}"]
    if report.mbox_from_line is not None:
        lines.append(f"mbox separator at byte {report.mbox_offset}: {_s(report.mbox_from_line)}")
    if not report.message_ids:
        lines.append(f"Message-ID: {EMPTY}")
    elif len(report.message_ids) == 1:
        lines.append(f"Message-ID: {_s(report.message_ids[0])}")
    else:
        lines.append(f"Message-ID: AMBIGUOUS, {len(report.message_ids)} headers:")
        lines += [f"  {_s(m)}" for m in report.message_ids]
    return lines


def format_report(report: Report) -> str:
    """The text section for 1 report, ending in a newline."""
    blocks = [
        _header_lines(report),
        _hop_lines(report.hops),
        _auth_lines(report.auth),
        _dkim_lines(report.dkim),
        _address_lines(report.addresses),
        _ioc_lines(report),
    ]
    return "\n\n".join("\n".join(b) for b in blocks) + "\n"


def write_text(reports: Iterable[Report], out: TextIO) -> None:
    """Write 1 section per report, separated by 1 empty line."""
    for n, report in enumerate(reports):
        if n:
            out.write("\n")
        out.write(format_report(report))
