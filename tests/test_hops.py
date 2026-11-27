from datetime import UTC, datetime, timedelta, timezone
from ipaddress import ip_address

import pytest

from conftest import FIXTURES
from mailhdr.hops import (
    RECEIVED_DATE_NO_ZONE,
    RECEIVED_DATE_UNPARSED,
    RECEIVED_UNPARSED,
    build_hops,
    hops_from_parsed,
    parse_date,
    parse_from_clause,
)
from mailhdr.loader import iter_parsed


def _hops(name):
    messages = list(iter_parsed(str(FIXTURES / name)))
    assert len(messages) == 1
    return hops_from_parsed(messages[0][2])


# from_ip of each hop, origin first (hop 1 first). None = the hop records no connecting IP.
EXPECTED_FROM_IP = {
    "gmail.eml": ["203.0.113.77", "198.51.100.25", None],
    "ipv6_hops.eml": ["2001:db8:300::abcd", "2001:db8:200::1", "2001:db8:100::25"],
    "malformed_received.eml": ["203.0.113.32", None, "198.51.100.30"],
    "o365_exchange.eml": [
        "203.0.113.40",
        "2603:10b6:408:fe:cafe::4d",
        "2603:10b6:408:fe::8",
        "2603:10b6:5:1c0::12",
    ],
    "postfix.eml": ["10.20.30.40", "198.51.100.9", "127.0.0.1"],
    "qmail.eml": [None, "203.0.113.12", None, None],
    "sendmail.eml": [None, "192.0.2.81", "192.0.2.80"],
    "spoofed.eml": ["127.0.0.1", "203.0.113.200", "198.51.100.2"],
    "thirdparty/cpython_msg_16.eml": [None, None, "169.232.10.18"],
    "thirdparty/cpython_msg_25.eml": [None, "204.245.199.98"],
    "thirdparty/mailparser_mail_malformed_1.eml": [
        "130.210.145.27",
        "129.212.207.5",
        "185.137.84.106",
        None,
    ],
    "thirdparty/mailparser_mail_malformed_2.eml": ["189.125.104.100", None],
    "thirdparty/mailparser_mail_test_17.eml": [
        None,
        "127.0.0.1",
        "152.228.133.10",
        "200.57.129.98",
    ],
    "thirdparty/mailparser_mail_test_8.eml": ["127.0.0.1", "198.23.142.158", None],
    "thirdparty/mailparser_mail_test_9.eml": [
        "223.152.177.168",
        "223.152.177.168",
        None,
        "218.15.33.11",
        None,
    ],
}


@pytest.mark.parametrize("name", sorted(EXPECTED_FROM_IP))
def test_hop_count_and_from_ip(name):
    hops = _hops(name)
    expected = [ip_address(v) if v else None for v in EXPECTED_FROM_IP[name]]
    assert len(hops) == len(expected)
    assert [h.index for h in hops] == list(range(1, len(expected) + 1))
    assert [h.from_ip for h in hops] == expected


def test_all_fixtures_covered():
    names = {str(p.relative_to(FIXTURES)) for p in FIXTURES.rglob("*.eml")}
    assert names == set(EXPECTED_FROM_IP)


def test_raw_is_verbatim_origin_first():
    hops = _hops("gmail.eml")
    assert hops[0].raw.startswith("from [192.0.2.10] (unknown [203.0.113.77])\n")
    assert hops[2].raw.startswith("by 2002:a05:6214:1c8c:b0:6f2:1a3b:4c5d with SMTP")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        # Postfix: HELO first, "rdns [ip]" in a comment; "unknown" is not an rDNS name.
        ("mail.example.org (mail.example.org. [198.51.100.25])",
         ("mail.example.org", "mail.example.org", "198.51.100.25")),
        ("[192.0.2.10] (unknown [203.0.113.77]) (Authenticated sender: bob@example.org)",
         ("[192.0.2.10]", None, "203.0.113.77")),
        # Sendmail with a nested "(may be forged)" comment.
        ("host.example.com (host.example.com [192.0.2.81] (may be forged))",
         ("host.example.com", "host.example.com", "192.0.2.81")),
        # IPv6 literal forms.
        ("mx6.example.net ([IPv6:2001:db8:100::25])", ("mx6.example.net", None, "2001:db8:100::25")),
        # Exchange: bare IP in a comment.
        ("smtp.example.com (203.0.113.40)", ("smtp.example.com", None, "203.0.113.40")),
        # qmail: rDNS first, HELO keyword in a comment.
        ("unknown (HELO smtp.example.com) (203.0.113.12)", ("smtp.example.com", None, "203.0.113.12")),
        ("c.netpar.com.br (HELO apus.netpar.com.br) (189.125.104.100)",
         ("apus.netpar.com.br", "c.netpar.com.br", "189.125.104.100")),
        ("unknown (HELO ) (185.137.84.106)", (None, None, "185.137.84.106")),
        # Exim: rDNS first, helo= in a comment; IP literal followed by a port.
        ("04d930f1.lyeo00hp.moneytrack.top ([127.0.0.1]:8615 helo=lyeo00hp.moneytrack.top)",
         ("lyeo00hp.moneytrack.top", "04d930f1.lyeo00hp.moneytrack.top", "127.0.0.1")),
        # Exim without rDNS: the first token is the IP literal.
        ("[204.245.199.98] (helo=zinfandel.lacita.com)",
         ("zinfandel.lacita.com", None, "204.245.199.98")),
        # An IP literal attached to an address is not preceded by an rDNS name.
        ("unknown (HELO ljhw) (zyb@sgis.com.cn@[223.152.177.168])",
         ("ljhw", None, "223.152.177.168")),
        # No IP anywhere.
        ("sims-ms-daemon", ("sims-ms-daemon", None, None)),
    ],
)
def test_parse_from_clause(value, expected):
    helo, rdns, ip = parse_from_clause(value)
    assert (helo, rdns, str(ip) if ip else None) == expected


def test_invalid_ip_literal_rejected():
    assert parse_from_clause("host (host [999.1.2.3])")[2] is None


def test_tls_flag():
    assert [h.tls for h in _hops("gmail.eml")] == [True, True, False]  # ESMTPSA, ESMTPS, SMTP
    assert [h.tls for h in _hops("postfix.eml")] == [False, True, False]
    # Exchange: cipher comment in "with"; hop 4 is "with HTTPS".
    assert all(h.tls for h in _hops("o365_exchange.eml"))
    # Cisco "ESMTP/TLS/<cipher>".
    assert [h.tls for h in _hops("thirdparty/mailparser_mail_test_17.eml")] == [
        False, False, True, False,
    ]


def test_field_values_unfolded_and_comments_separated():
    gmail = _hops("gmail.eml")
    assert gmail[1].for_addr == "alice@example.net"  # TLS comment removed from "for"
    assert gmail[1].by_host == "mx.google.com"
    o365 = _hops("o365_exchange.eml")
    assert o365[0].with_proto == "Microsoft SMTP Server"
    assert o365[0].by_host == "BN2PEPF000044A1.mail.protection.outlook.example"
    assert o365[2].timestamp_raw == "Wed, 11 Nov 2026 14:02:10 +0000"  # folded in the header
    assert _hops("sendmail.eml")[1].by_host == "gw.example.com"


def test_timestamps_utc_and_delays():
    hops = _hops("postfix.eml")
    assert hops[1].timestamp_raw == "Thu, 12 Nov 2026 09:30:04 +0100 (CET)"
    assert hops[1].timestamp == datetime(2026, 11, 12, 8, 30, 4, tzinfo=UTC)
    assert hops[1].timestamp.utcoffset() == timedelta(0)
    assert [h.delay_s for h in hops] == [None, 2.0, 1.0]
    assert [h.delay_s for h in _hops("spoofed.eml")] == [None, -5100.0, -300.0]


def test_malformed_received():
    hops = _hops("malformed_received.eml")
    # Hop 1: unparseable date, so neither hop 1 nor hop 2 has a delay.
    assert hops[0].timestamp is None
    assert RECEIVED_DATE_UNPARSED in hops[0].parse_errors
    # Hop 2: raw only (unclosed comment). The defect at file index 1 maps to hop 3 - 1 = 2.
    assert hops[1].parse_errors == [
        RECEIVED_UNPARSED,
        "received_header_defect: unclosed-comment (recovered=false)",
    ]
    # The date after the last ";" of the raw header is still parsed.
    assert hops[1].timestamp == datetime(2026, 11, 16, 7, 0, 3, tzinfo=UTC)
    assert [h.delay_s for h in hops] == [None, None, 2.0]


def test_recovered_defect_mapped_to_hop():
    # The defect is at file index 2 of 3 Received headers, so it belongs to hop 1.
    hops = _hops("thirdparty/mailparser_mail_test_8.eml")
    assert hops[0].parse_errors == [
        "received_header_defect: misplaced-date-separator (recovered=true)"
    ]
    assert hops[1].parse_errors == hops[2].parse_errors == []


def test_raw_only_hop_without_defect_flagged():
    # mail-parser returns only raw/hop/delay for some headers and records no defect for them.
    hops = build_hops(
        [{"raw": "Jane Doe", "hop": 1, "delay": 0}],
        ["Jane Doe"],
    )
    assert hops[0].parse_errors == [RECEIVED_UNPARSED]
    assert hops[0].timestamp_raw is None


def test_mailparser_delay_ignored_when_timestamp_missing():
    received = [
        {"from": "a.example", "by": "b.example", "date": "garbage", "date_utc": None,
         "hop": 1, "delay": 0},
        {"from": "b.example", "by": "c.example", "date": "Mon, 16 Nov 2026 07:00:00 +0000",
         "date_utc": "2026-11-16T07:00:00+00:00", "hop": 2, "delay": 0},
    ]
    hops = build_hops(received, ["r2", "r1"])
    assert [h.delay_s for h in hops] == [None, None]
    assert [h.raw for h in hops] == ["r1", "r2"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Tue, 10 Nov 2026 08:15:41 -0800 (PST)",
         datetime(2026, 11, 10, 8, 15, 41, tzinfo=timezone(timedelta(hours=-8)))),
        ("14 Nov 2026 11:44:59 -0000", datetime(2026, 11, 14, 11, 44, 59, tzinfo=UTC)),
        ("Mon, 23 Dec 2024 02:56:45.719 +0000 (UTC)",
         datetime(2024, 12, 23, 2, 56, 45, 719000, tzinfo=UTC)),
        ("2002-08-22 13:51:37.123456789 +0100 UTC",
         datetime(2002, 8, 22, 13, 51, 37, 123456, tzinfo=timezone(timedelta(hours=1)))),
        ("2002-08-22 13:51:37 UTC", datetime(2002, 8, 22, 13, 51, 37, tzinfo=UTC)),
        ("08/22/2002 13:51:37", datetime(2002, 8, 22, 13, 51, 37)),
        ("Jul, 31 2002 5:21:52 PM +0400", None),
        ("22/08/2002 10:25:57", None),
        ("Someday, 99 Smarch 20X6 25:61:61 +9999", None),
        ("", None),
    ],
)
def test_parse_date(text, expected):
    result = parse_date(text)
    assert result == expected
    if expected is not None:
        assert (result.tzinfo is None) == (expected.tzinfo is None)


def test_naive_date_flagged_and_excluded_from_delay():
    received = [
        {"from": "a.example", "by": "b.example", "date": "08/22/2002 13:51:37", "date_utc": None,
         "hop": 1, "delay": 0},
        {"from": "b.example", "by": "c.example", "date": "Thu, 22 Aug 2002 13:51:40 +0000",
         "date_utc": "2002-08-22T13:51:40+00:00", "hop": 2, "delay": 0},
    ]
    hops = build_hops(received, ["r2", "r1"])
    assert hops[0].parse_errors == [RECEIVED_DATE_NO_ZONE]
    assert hops[0].timestamp == datetime(2002, 8, 22, 13, 51, 37)
    assert hops[1].delay_s is None
