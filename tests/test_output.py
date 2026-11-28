import json
from datetime import datetime, timezone

from mailhdr.analyze import analyze
from mailhdr.loader import parse_message
from mailhdr.output import escape_undecodable
from mailhdr.output.json_out import report_to_json
from mailhdr.output.text import format_delay, format_report, format_time, sanitize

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
    text = format_report(analyze("x", parse_message(HOSTILE)))
    assert "\x1b" not in text and RLO not in text
    assert "\\xff\\xfe Bob" in text
    assert "\\u202eevil" in text  # valid UTF-8 bytes decoded, then the override escaped
    text.encode("utf-8")  # no lone surrogate remains


def test_jsonl_is_ascii_and_round_trips_undecodable_bytes():
    line = report_to_json(analyze("x", parse_message(HOSTILE)))
    assert line.isascii() and "\n" not in line
    obj = json.loads(line)
    assert obj["addresses"][0]["display_name"] == "\udcff\udcfe Bob"
    assert ["Subject", "a\x1b[31mred"] in obj["headers_raw"]


def test_text_no_received_header():
    report = analyze("x", parse_message(b"From: a@example.org\n\nbody\n"))
    assert "Hops: none (no Received header)" in format_report(report)
