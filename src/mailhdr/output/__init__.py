"""Output writers: the terminal text report and JSON Lines.

Each writer takes an iterable of ``Report`` objects and a text stream, and writes each report as
it arrives, so an mbox is never held in memory as a list of reports.

Raw 8-bit header bytes
----------------------
The stdlib ``compat32`` parser decodes header bytes as ASCII with ``surrogateescape``: each byte
0x80..0xFF becomes the lone surrogate code point U+DC80..U+DCFF, including the bytes of valid
UTF-8 sequences (RFC 6532 headers). A lone surrogate cannot be encoded as UTF-8.

- Text output calls ``escape_undecodable``: the surrogates are converted back to bytes, valid
  UTF-8 sequences are decoded, and each remaining invalid byte is written as the 4 characters
  ``\\xNN`` (lowercase hex, from the ``backslashreplace`` error handler).
- JSON Lines output keeps the surrogates and emits each as the JSON escape ``\\udcNN``
  (``ensure_ascii=True``). A consumer recovers the original bytes with
  ``value.encode("utf-8", "surrogateescape")``.
"""

from __future__ import annotations

import re

_SURROGATE_RE = re.compile("[\udc80-\udcff]")


def escape_undecodable(value: str) -> str:
    """Decode surrogate-escaped UTF-8 sequences; write each other escaped byte as ``\\xNN``."""
    if not _SURROGATE_RE.search(value):
        return value
    try:
        data = value.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        # A surrogate outside U+DC80..U+DCFF is present; escape the byte surrogates one by one.
        return _SURROGATE_RE.sub(lambda m: f"\\x{ord(m.group()) - 0xDC00:02x}", value)
    return data.decode("utf-8", "backslashreplace")
