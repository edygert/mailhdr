import json
from datetime import datetime, timezone

from mailhdr.analyze import analyze
from mailhdr.output import escape_undecodable
from mailhdr.output.json_out import report_to_json
from mailhdr.output.text import (
    format_delay,
    format_report,
    format_time,
    other_headers,
    sanitize,
    truncate,
)

HOSTILE = (
    b"From: \xff\xfe Bob <bob@example.org>\n"
    b"To: \xe2\x80\xaeevil <kim@example.net>\n"
    b"Subject: a\x1b[31mred\n"
    b"Received: from a.example.org by b.example.org; Tue, 10 Nov 2026 16:15:39 +0000\n"
    b"\n"
    b"body\n"
)


def test_escape_undecodable():
    assert escape_undecodable("a\udcffb\udc80") == "a\\xffb\\x80"
    assert escape_undecodable("Jos\udcc3\udca9") == "Jos\u00e9"
    assert escape_undecodable("\ud800\udcff") == "\ud800\\xff"


RLO = chr(0x202E)  # RIGHT-TO-LEFT OVERRIDE; written with chr() to keep this file ASCII-only
ZWSP = chr(0x200B)  # ZERO WIDTH SPACE
E_ACUTE = chr(0xE9)


def test_sanitize_controls_and_format_chars():
    assert sanitize("a\x1b[31m") == "a\\x1b[31m"
    assert sanitize("x\ny\tz") == "x\\x0ay\\x09z"
    assert sanitize(RLO + "evil") == "\\u202eevil"
    assert sanitize(ZWSP) == "\\u200b"
    assert sanitize("Jos" + E_ACUTE) == "Jos" + E_ACUTE


def test_format_time_and_delay():
    assert format_time(datetime(2026, 11, 10, 16, 15, 39, tzinfo=timezone.utc)) == (
        "2026-11-10 16:15:39"
    )
    assert format_time(datetime(2026, 11, 10, 16, 15, 39, 250000)) == (
        "2026-11-10 16:15:39.250000 (no zone)"
    )
    assert format_time(None) == "-"
    assert format_delay(2.0) == "2"
    assert format_delay(0.25) == "0.25"
    assert format_delay(-3.0) == "-3"
    assert format_delay(None) == "-"


def test_text_report_escapes_hostile_values():
    text = format_report(analyze("x", HOSTILE))
    assert "\x1b" not in text and RLO not in text
    assert "\\xff\\xfe Bob" in text
    assert "\\u202eevil" in text  # valid UTF-8 bytes decoded, then the override escaped
    text.encode("utf-8")  # no lone surrogate remains


def test_jsonl_is_ascii_and_round_trips_undecodable_bytes():
    line = report_to_json(analyze("x", HOSTILE))
    assert line.isascii() and "\n" not in line
    obj = json.loads(line)
    assert obj["addresses"][0]["display_name"] == "\udcff\udcfe Bob"
    assert ["Subject", " a\x1b[31mred"] in obj["headers_raw"]


def test_text_no_received_header():
    report = analyze("x", b"From: a@example.org\n\nbody\n")
    assert "RECEIVED  none (no Received header)" in format_report(report)


def test_text_hop_flags_are_inside_the_hop():
    report = analyze("x", (
        b"Received: from a.example ([192.0.2.1]) by b.example; 08/22/2002 13:51:37\n"
        b"From: a@example.org\n\nbody\n"
    ))
    lines = format_report(report).splitlines()
    start = lines.index("  1  2002-08-22 13:51:37 (no zone)")
    hop = lines[start:lines.index("AUTHENTICATION RESULTS  none recorded")]
    assert "     date text as written: 08/22/2002 13:51:37" in hop
    assert any(line.startswith("     !    received_date_no_zone: ") for line in hop)


def test_text_long_values_truncated_with_omitted_count():
    long_host = "a" * 60 + ".example.org"  # 72 characters
    report = analyze("x", (
        f"Received: from {long_host} ([192.0.2.1]) by {long_host} with ESMTP;"
        f" Wed, 1 Jan 2020 10:11:12 +0000\nX-Originating-IP: [192.0.2.9]\n"
        f"From: a@{long_host}\nSubject: {'s' * 150}\n\nbody\n".encode()
    ))
    lines = format_report(report).splitlines()
    assert max(len(line) for line in lines) <= 100
    # A value that fits is complete; the 150-character Subject is cut and marked.
    assert f"     by   {long_host}" in lines
    [subject] = [line for line in lines if line.startswith("  Subject")]
    # 100 columns - 14 (prefix) - 27 (suffix) = 59; 44 characters + "...(+106 chars)".
    assert subject.endswith("s" * 44 + "...(+106 chars)   (header text as written)")
    # The artifact list truncates the hostname (first found in From) at 48 columns.
    assert "  hostname  " + "a" * 34 + "...(+38 chars)  From" in lines


def test_truncate():
    assert truncate("abcdef", 6) == "abcdef"
    assert truncate("a" * 40, 20) == "a" * 6 + "...(+34 chars)"


def test_text_other_headers_lists_the_headers_no_section_shows():
    report = analyze("x", (
        b"Received: from a.example ([192.0.2.1]) by b.example; Wed, 1 Jan 2020 10:11:12 +0000\n"
        b"Authentication-Results: mx.example; spf=pass smtp.mailfrom=a.example\n"
        b"Authentication-Results: mx.example; none\n"
        b"X-Rules: \n \t0-0-0\n"
        b"X-Empty:\n"
        b"User-Agent:  Mailer/1.0\n"
        b"From: a@example.org\nSubject: s\nDate: Wed, 1 Jan 2020 10:11:12 +0000\n"
        b"Message-ID: <m@example.org>\n\nbody\n"
    ))
    lines = format_report(report).splitlines()
    start = lines.index("OTHER HEADERS  4; header text as written, whitespace collapsed")
    # The Authentication-Results header that yielded no result is listed; the one that did is
    # shown under AUTHENTICATION RESULTS. Headers whose values are artifacts are still listed.
    assert lines[start + 1:] == [
        "  Authentication-Results  mx.example; none",
        "  X-Rules                 0-0-0",
        "  X-Empty                 (empty)",
        "  User-Agent              Mailer/1.0",
    ]
    assert [n for n, _ in other_headers(report)] == [
        "Authentication-Results", "X-Rules", "X-Empty", "User-Agent"
    ]


def test_text_other_headers_none():
    report = analyze("x", b"From: a@example.org\n\nbody\n")
    assert format_report(report).splitlines()[-1] == "OTHER HEADERS  none"
