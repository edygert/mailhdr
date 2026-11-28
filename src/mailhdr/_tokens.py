"""RFC 5322 comment handling shared by the Received and Authentication-Results parsers.

A comment is text between ``(`` and ``)``. Comments nest, and a backslash quoted-pair (``\\(``)
does not open or close one. Parentheses inside a quoted string (``"..."``) are not comments.
An unclosed comment extends to the end of the input.
"""

from __future__ import annotations

import re

_FOLD_RE = re.compile(r"\r?\n(?=[ \t])")
_WS_RE = re.compile(r"\s+")


def unfold(value: str) -> str:
    """Remove header folding: delete each CRLF or LF that is followed by a space or tab.

    The following whitespace character is kept (RFC 5322 section 2.2.3). A trailing line break
    with no following whitespace is also removed.
    """
    return _FOLD_RE.sub("", value).rstrip("\r\n")


def _scan(value: str) -> tuple[str, list[str]]:
    """Split ``value`` into (text outside comments, list of top-level comment contents).

    Each comment is replaced by one space in the outside text. Each returned comment content
    excludes its outer parentheses and keeps nested comments verbatim.
    """
    outside: list[str] = []
    comments: list[str] = []
    current: list[str] = []
    depth = 0
    in_quote = False
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n and (depth > 0 or in_quote):
            pair = value[i : i + 2]
            (current if depth > 0 else outside).append(pair)
            i += 2
            continue
        if depth == 0:
            if ch == '"':
                in_quote = not in_quote
                outside.append(ch)
            elif ch == "(" and not in_quote:
                depth = 1
                current = []
                outside.append(" ")
            else:
                outside.append(ch)
        else:
            if ch == "(":
                depth += 1
                current.append(ch)
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    comments.append("".join(current))
                else:
                    current.append(ch)
            else:
                current.append(ch)
        i += 1
    if depth > 0:
        comments.append("".join(current))
    return "".join(outside), comments


def split_top_level(value: str, sep: str = ";") -> list[str]:
    """Split ``value`` on each ``sep`` character that is outside comments and quoted strings.

    The returned segments keep their comments, quoted strings, and surrounding whitespace.
    ``sep`` must be a single character other than ``(``, ``)``, ``"``, and ``\\``.
    """
    segments: list[str] = []
    current: list[str] = []
    depth = 0
    in_quote = False
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n and (depth > 0 or in_quote):
            current.append(value[i : i + 2])
            i += 2
            continue
        if depth == 0 and ch == '"':
            in_quote = not in_quote
        elif not in_quote and ch == "(":
            depth += 1
        elif not in_quote and ch == ")" and depth > 0:
            depth -= 1
        elif depth == 0 and not in_quote and ch == sep:
            segments.append("".join(current))
            current = []
            i += 1
            continue
        current.append(ch)
        i += 1
    segments.append("".join(current))
    return segments


def is_terminated(value: str) -> bool:
    """True when every comment and quoted string in ``value`` is closed."""
    depth = 0
    in_quote = False
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and (depth > 0 or in_quote):
            if i + 1 == len(value):
                return False
            i += 2
            continue
        if in_quote:
            in_quote = ch != '"'
        elif ch == '"' and depth == 0:
            in_quote = True
        elif ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        i += 1
    return depth == 0 and not in_quote


def strip_comments(value: str) -> str:
    """Return ``value`` with all comments removed and runs of whitespace collapsed to 1 space."""
    outside, _ = _scan(value)
    return _WS_RE.sub(" ", outside).strip()


def extract_comments(value: str) -> list[str]:
    """Return the contents of the top-level comments in ``value``, in order of appearance."""
    _, comments = _scan(value)
    return comments
