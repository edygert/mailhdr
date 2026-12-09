"""Terminal text report.

1 section per message, at most ``WIDTH`` (100) columns per line, in this order: the source
(mbox separator, Message-ID, and the Date and Subject header text as written; a Subject whose
RFC 2047 encoded words all decode is also shown decoded), the addresses,
the Received hops (1 block per hop, oldest first), the recorded authentication results (grouped
by the header they came from), the DKIM signatures, the artifacts (grouped by type), and the
other headers (every header field whose content no earlier section shows). A list
of items (authentication properties, the HELO/rDNS/IP of a hop) wraps between items. A single
value that does not fit is truncated and ends in ``...(+N chars)``, N being the number of
characters omitted (``truncate``); an artifact value is truncated at 48 columns. The JSON Lines
output keeps every value in full, and it alone holds a URL artifact's ``query_params``.

Notation: ``-`` is a value that is absent or unknown. Flags are written in capitals
(``LENIENT``, ``AMBIGUOUS``, ``FREE TEXT``, ``CONTRADICTORY``), and each hop parse error is a
line that starts with ``!`` inside its hop.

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

import re
import textwrap
import unicodedata
from collections.abc import Iterable, Sequence
from datetime import datetime
from itertools import groupby
from typing import TextIO

from mailhdr.addresses import ADDRESS_HEADERS
from mailhdr.auth import decode_encoded_words
from mailhdr.hops import RECEIVED_UNPARSED
from mailhdr.model import Address, Artifact, AuthResult, DkimSig, Hop, Report
from mailhdr.output import escape_undecodable

EMPTY = "-"
WIDTH = 100
# An RFC 2047 encoded word; one left in a decoded value means it did not decode.
_ENCODED_WORD_RE = re.compile(r"=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=")
_ESCAPED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Zl", "Zp"})
_ARTIFACT_ORDER = ("ip", "email", "hostname", "url", "mailer")
_ARTIFACT_VALUE_WIDTH = 48  # an artifact value longer than this is truncated in the text report
_AR_HEADERS = frozenset({"authentication-results", "arc-authentication-results"})
# Headers whose content the source, ADDRESSES, and RECEIVED sections show.
_SHOWN_HEADERS = frozenset({"message-id", "date", "subject", "received"}) | ADDRESS_HEADERS
# Headers that the AUTHENTICATION RESULTS and DKIM SIGNATURES sections show when they yield a
# result; one that yields none is listed under OTHER HEADERS.
_AUTH_HEADERS = frozenset(
    {"authentication-results", "arc-authentication-results", "arc-seal", "received-spf",
     "dkim-signature"}
)
_OTHER_NAME_WIDTH = 40  # a header name longer than this is truncated in OTHER HEADERS

# Meaning of each hop parse-error code, printed after the code.
_PARSE_ERROR_TEXT = {
    "received_unparsed": "mail-parser split no clause from the header",
    "received_date_unparsed": "the date text did not parse",
    "received_date_no_zone": "the date has no zone; time has no offset",
    "received_date_invalid_zone": "the zone is not +hhmm/-hhmm or a name; time has no offset",
    "received_date_unknown_zone": "the zone name has no defined meaning; time has no offset",
    "received_date_nonstandard": "the date is not RFC 5322 date-time syntax",
    "received_date_weekday_mismatch": "the weekday contradicts the date",
    "received_from_ip_nonstandard": "an IP is in a position RFC 5321 does not define",
}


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


def truncate(value: str, room: int) -> str:
    """``value`` cut to ``room`` columns, ending in ``...(+N chars)`` for the N characters
    omitted; unchanged when it fits. JSON Lines output keeps every value in full."""
    if len(value) <= room:
        return value
    keep = room
    while keep > 0:
        marker = f"...(+{len(value) - keep} chars)"
        if keep + len(marker) <= room:
            return value[:keep] + marker
        keep -= 1
    return f"...(+{len(value)} chars)"


def _line(prefix: str, value: str, suffix: str = "") -> list[str]:
    """``prefix + value + suffix`` on 1 line of at most ``WIDTH`` columns; ``value`` is
    truncated so that the suffix (a label such as ``(header text as written)``) stays whole."""
    return [(prefix + truncate(value, WIDTH - len(prefix) - len(suffix)) + suffix).rstrip()]


def _wrap(prefix: str, text: str, indent: int | None = None) -> list[str]:
    """``prefix + text`` wrapped at ``WIDTH`` between words; continuation lines are indented to
    ``indent`` (default: the width of ``prefix``). A word that does not fit on a continuation
    line is truncated (``truncate``)."""
    indent = len(prefix) if indent is None else indent
    room = WIDTH - max(indent, len(prefix))
    lines = textwrap.wrap(
        re.sub(r"\S+", lambda m: truncate(m.group(), room), text),
        width=WIDTH,
        initial_indent=prefix,
        subsequent_indent=" " * indent,
        break_long_words=False,
        break_on_hyphens=False,
    )
    return lines or [prefix.rstrip()]


def _row(cells: Sequence[str], widths: Sequence[int], indent: int) -> list[str]:
    """1 row of columns separated by 2 spaces; the last cell wraps under its own column, and a
    word of it that does not fit there is truncated."""
    head = " " * indent + "".join(
        c.ljust(w) + "  " for c, w in zip(cells[:-1], widths[:-1], strict=True)
    )
    return [line.rstrip() for line in _wrap(head, cells[-1])]


def _title(name: str, note: str = "") -> str:
    return f"{name}  {note}".rstrip()


# --- Source ---------------------------------------------------------------------------------


def _source_lines(report: Report) -> list[str]:
    lines = ["=" * WIDTH, *_line("", _s(report.source))]
    # (label, value, suffix): the value is truncated to fit; the suffix is kept whole.
    fields: list[tuple[str, str, str]] = []
    if report.mbox_from_line is not None:
        fields.append(
            ("mbox", _s(report.mbox_from_line), f"   (separator at byte {report.mbox_offset})")
        )
    if not report.message_ids:
        fields.append(("Message-ID", EMPTY, ""))
    elif len(report.message_ids) == 1:
        fields.append(("Message-ID", _s(report.message_ids[0]), ""))
    else:
        fields.append(
            ("Message-ID", f"AMBIGUOUS: {len(report.message_ids)} Message-ID headers", "")
        )
        fields += [("", _s(m), "") for m in report.message_ids]
    for wanted in ("Date", "Subject"):
        values = [v for n, v in report.headers_raw if n.strip().lower() == wanted.lower()]
        if not values:
            fields.append((wanted, EMPTY, ""))
        for value in values:
            fields.append((wanted, _s(" ".join(value.split())), "   (header text as written)"))
            decoded = decode_encoded_words(value)
            if decoded is not None and not _ENCODED_WORD_RE.search(decoded):
                fields.append(("", _s(" ".join(decoded.split())), "   (decoded)"))
    label = max(len(name) for name, _, _ in fields)
    for name, value, suffix in fields:
        lines += _line(f"  {name.ljust(label)}  ", value, suffix)
    return lines


# --- Addresses ------------------------------------------------------------------------------


def _mailbox(a: Address, room: int) -> str:
    """The mailbox in ``room`` columns. The display name is truncated first, then the address;
    the ``LENIENT`` flag is always kept."""
    if a.address is None:
        return truncate(f"(no mailbox)  raw: {_s(' '.join(a.raw.split()))}", room)
    if a.address == "":
        return "<>  (null reverse-path)"
    flag = "   LENIENT" if a.lenient else ""
    address = "<" + truncate(_s(a.address), room - len(flag) - 2) + ">"
    if not a.display_name:
        return address + flag
    name_room = room - len(address) - len(flag) - 3  # 2 quotes and 1 space
    if name_room < 20:  # no room for a useful part of the display name
        return truncate(address + flag + "   (display name omitted)", room)
    return f'"{truncate(_s(a.display_name), name_room)}" {address}{flag}'


def _address_lines(addresses: Sequence[Address]) -> list[str]:
    if not addresses:
        return [_title("ADDRESSES", "none")]
    label = max(len(_s(a.header)) for a in addresses)
    lines = ["ADDRESSES"]
    for a in addresses:
        prefix = f"  {_s(a.header).ljust(label)}  "
        lines.append(prefix + _mailbox(a, WIDTH - len(prefix)))
    return lines


# --- Received hops --------------------------------------------------------------------------


def _hop_title(h: Hop, number_width: int) -> str:
    when = "no timestamp" if h.timestamp is None else format_time(h.timestamp)
    title = f"  {str(h.index).rjust(number_width)}  {when}"
    if h.delay_s is not None:
        sign = "+" if h.delay_s >= 0 else ""
        title += f"   {sign}{format_delay(h.delay_s)} s"
    return title


def _comments_add_text(h: Hop) -> bool:
    """True when the from-clause comments hold text other than the HELO, rDNS, and IP that the
    ``from`` line already shows (for example ``may be forged``); JSON always has them."""
    shown = {t.lower() for t in (h.from_helo, h.from_rdns, str(h.from_ip) if h.from_ip else None)
             if t}
    for comment in h.from_comments:
        words = comment.replace("[", " ").replace("]", " ").replace("IPv6:", " ").split()
        if any(w.lower().rstrip(".") not in shown for w in words):
            return True
    return False


def _tls_text(h: Hop) -> str:
    if h.tls is None and h.tls_evidence:
        return f"-   CONTRADICTORY: {_s(h.tls_evidence)}"
    if h.tls is None:
        return EMPTY
    return f"{'yes' if h.tls else 'no'}   {_s(h.tls_evidence)}"


def _hop_block(h: Hop, number_width: int) -> list[str]:
    pad = " " * (2 + number_width + 2)
    field = pad + "     "  # continuation indent: under the value of a 4-letter field label
    lines = [_hop_title(h, number_width)]

    def add(label: str, value: str) -> None:  # 1 value on 1 line, truncated to fit
        lines.extend(_line(f"{pad}{label.ljust(5)}", value))

    def add_list(label: str, value: str) -> None:  # labeled items, wrapped between items
        lines.extend(_wrap(f"{pad}{label.ljust(5)}", value, len(field)))

    if RECEIVED_UNPARSED in h.parse_errors:
        add("raw", _s(" ".join(h.raw.split())))
    else:
        add_list("from", f"helo {_s(h.from_helo)}   rdns {_s(h.from_rdns)}   ip {_s(h.from_ip)}")
        if _comments_add_text(h):
            add("", "comments: " + "  ".join(f"({_s(c)})" for c in h.from_comments))
        add("by", _s(h.by_host))
        parts = [_s(h.with_proto)]
        if h.id:
            parts.append(f"id {_s(h.id)}")
        if h.for_addr:
            parts.append(f"for {_s(h.for_addr)}")
        add_list("with", "   ".join(parts))
    add("tls", _tls_text(h))
    if h.timestamp_raw is not None and (
        h.timestamp is None or h.timestamp.tzinfo is None or h.parse_errors
    ):
        add("date", f"text as written: {_s(h.timestamp_raw)}")
    for error in h.parse_errors:
        code = error.split(":", 1)[0]
        meaning = _PARSE_ERROR_TEXT.get(code)
        add("!", f"{_s(error)}: {meaning}" if meaning else _s(error))
    return lines


def _hop_lines(hops: Sequence[Hop]) -> list[str]:
    if not hops:
        return [_title("RECEIVED", "none (no Received header)")]
    lines = [_title("RECEIVED", f"{len(hops)} hops, oldest first, times in UTC")]
    number_width = len(str(len(hops)))
    for h in hops:
        lines += _hop_block(h, number_width)
    return lines


# --- Authentication results -----------------------------------------------------------------


def _method(r: AuthResult) -> str:
    return f"{r.method}/{r.method_version}" if r.method_version else r.method


def _auth_details(r: AuthResult) -> str:
    parts = []
    if r.reason is not None:
        parts.append(f'reason="{r.reason}"')
    parts += [f"{k}={v}" for k, v in r.properties.items()]
    parts += [f"{k}=AMBIGUOUS[{' | '.join(v)}]" for k, v in r.duplicate_properties.items()]
    return _s(" ".join(parts))


def _group_title(first: AuthResult) -> str:
    title = f"  {_s(first.source_header)}"
    if first.arc_instance is not None:
        title += f"  i={first.arc_instance}"
    if first.source_header.lower() != "arc-seal":
        title += f"   recorded by {_s(first.recorded_by)}"
    if first.lenient:
        reason = (
            "duplicated tag names"
            if first.source_header.lower() == "arc-seal"
            else "not RFC 8601 syntax"
        )
        title += f"   LENIENT: {reason}"
    return title


def _auth_lines(auth: Sequence[AuthResult]) -> list[str]:
    if not auth:
        return [_title("AUTHENTICATION RESULTS", "none recorded")]
    lines = [_title("AUTHENTICATION RESULTS", "as recorded in the headers; not verified")]
    method_w = max(len(_s(_method(r))) for r in auth)
    result_w = max(len(_s(r.result)) for r in auth)
    for _index, group in groupby(auth, key=lambda r: (r.header_index, r.source_header)):
        results = list(group)
        lines.append(_group_title(results[0]))
        for r in results:
            cells = [_s(_method(r)), _s(r.result), _auth_details(r)]
            if cells[2] == EMPTY:
                cells[2] = ""
            lines += _row(cells, [method_w, result_w, 0], 4)
    return lines


# --- DKIM signatures ------------------------------------------------------------------------


def _dkim_block(n: int, d: DkimSig, number_width: int) -> list[str]:
    pad = " " * (2 + number_width + 2)
    lines = _wrap(
        f"  {str(n).rjust(number_width)}  ",
        f"d={_s(d.domain)}   s={_s(d.selector)}   a={_s(d.algorithm)}",
    )

    def add(label: str, value: str) -> None:
        lines.extend(_line(f"{pad}{label.ljust(12)} ", value))

    add("signed at", f"{format_time(d.signed_at)} (t=)   expires {format_time(d.expires_at)} (x=)")
    signed = EMPTY if d.from_signed is None else ("yes" if d.from_signed else "no")
    add("From signed", signed)
    add("h=", _s(":".join(d.signed_headers)))
    if d.lenient:
        add("!", "LENIENT: a tag name occurs more than once (RFC 6376 section 3.2)")
    for tag, values in d.duplicate_tags.items():
        add("!", f"AMBIGUOUS {_s(tag)}=: {' | '.join(map(_s, values))}")
    return lines


def _dkim_lines(dkim: Sequence[DkimSig]) -> list[str]:
    if not dkim:
        return [_title("DKIM SIGNATURES", "none")]
    lines = [_title("DKIM SIGNATURES", "not verified")]
    number_width = len(str(len(dkim)))
    for n, d in enumerate(dkim, start=1):
        lines += _dkim_block(n, d, number_width)
    return lines


# --- Artifacts ------------------------------------------------------------------------------


def _artifact_lines(artifacts: Sequence[Artifact]) -> list[str]:
    if not artifacts:
        return [_title("ARTIFACTS", "none")]
    lines = [_title("ARTIFACTS", f"{len(artifacts)}; header of first occurrence")]
    types = [t for t in _ARTIFACT_ORDER if any(i.type == t for i in artifacts)]
    types += sorted({i.type for i in artifacts} - set(_ARTIFACT_ORDER))
    type_w = max(len(t) for t in types)
    for type_ in types:
        group = [i for i in artifacts if i.type == type_]
        value_w = min(max(len(_s(i.value)) for i in group), _ARTIFACT_VALUE_WIDTH)
        if type_ == "ip":
            class_w = max(len(_s(i.ip_class)) for i in group)
        for k, i in enumerate(group):
            cells = [type_ if k == 0 else "", truncate(_s(i.value), value_w)]
            widths = [type_w, value_w]
            if type_ == "ip":
                cells.append(_s(i.ip_class))
                widths.append(class_w)
            head = "  " + "".join(c.ljust(w) + "  " for c, w in zip(cells, widths, strict=True))
            flag = "   FREE TEXT" if i.free_text else ""
            lines.append(
                (head + truncate(_s(i.source_header), WIDTH - len(head) - len(flag)) + flag).rstrip()
            )
    return lines


# --- Other headers --------------------------------------------------------------------------


def other_headers(report: Report) -> list[tuple[str, str]]:
    """The ``headers_raw`` pairs, in file order, whose content no other section of the text
    report shows: every header except Message-ID, Date, Subject, Received, and the address
    headers, and except an authentication header (Authentication-Results,
    ARC-Authentication-Results, ARC-Seal, Received-SPF, DKIM-Signature) that yielded at least 1
    entry in ``auth`` or ``dkim``. The artifacts extracted from a header do not count as showing
    it."""
    parsed = {r.header_index for r in report.auth} | {d.header_index for d in report.dkim}
    out = []
    for index, (name, value) in enumerate(report.headers_raw):
        key = name.strip().lower()
        if key in _SHOWN_HEADERS or (key in _AUTH_HEADERS and index in parsed):
            continue
        out.append((name, value))
    return out


def _other_lines(report: Report) -> list[str]:
    others = other_headers(report)
    if not others:
        return [_title("OTHER HEADERS", "none")]
    note = f"{len(others)}; header text as written, whitespace collapsed"
    lines = [_title("OTHER HEADERS", note)]
    name_w = min(max(len(_s(n)) for n, _ in others), _OTHER_NAME_WIDTH)
    for name, value in others:
        text = " ".join(value.split())
        prefix = f"  {truncate(_s(name), name_w).ljust(name_w)}  "
        lines += _line(prefix, _s(text) if text else "(empty)")
    return lines


# --- Report ---------------------------------------------------------------------------------


def format_report(report: Report) -> str:
    """The text section for 1 report, ending in a newline."""
    blocks = [
        _source_lines(report),
        _address_lines(report.addresses),
        _hop_lines(report.hops),
        _auth_lines(report.auth),
        _dkim_lines(report.dkim),
        _artifact_lines(report.artifacts),
        _other_lines(report),
    ]
    return "\n\n".join("\n".join(b) for b in blocks) + "\n"


def write_text(reports: Iterable[Report], out: TextIO) -> None:
    """Write 1 section per report, separated by 1 empty line."""
    for n, report in enumerate(reports):
        if n:
            out.write("\n")
        out.write(format_report(report))
