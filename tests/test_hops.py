from datetime import UTC, datetime, timedelta, timezone
from ipaddress import ip_address

import pytest

from conftest import FIXTURES
from mailhdr.hops import (
    RECEIVED_DATE_INVALID_ZONE,
    RECEIVED_DATE_NO_ZONE,
    RECEIVED_DATE_NONSTANDARD,
    RECEIVED_DATE_UNKNOWN_ZONE,
    RECEIVED_DATE_UNPARSED,
    RECEIVED_DATE_WEEKDAY_MISMATCH,
    RECEIVED_FROM_IP_NONSTANDARD,
    RECEIVED_UNPARSED,
    build_hops,
    hops_from_parsed,
    parse_date,
    parse_from_clause,
    weekday_contradicts,
)
from mailhdr.loader import iter_parsed, parse_message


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
        # Postfix writes "unknown" when the reverse lookup found no name; kept as written.
        ("[192.0.2.10] (unknown [203.0.113.77]) (Authenticated sender: bob@example.org)",
         ("[192.0.2.10]", "unknown", "203.0.113.77")),
        # Sendmail with a nested "(may be forged)" comment.
        ("host.example.com (host.example.com [192.0.2.81] (may be forged))",
         ("host.example.com", "host.example.com", "192.0.2.81")),
        # IPv6 literal forms.
        ("mx6.example.net ([IPv6:2001:db8:100::25])", ("mx6.example.net", None, "2001:db8:100::25")),
        # Exchange: bare IP in a comment.
        ("smtp.example.com (203.0.113.40)", ("smtp.example.com", None, "203.0.113.40")),
        # qmail: rDNS first, HELO keyword in a comment.
        ("unknown (HELO smtp.example.com) (203.0.113.12)",
         ("smtp.example.com", "unknown", "203.0.113.12")),
        ("c.netpar.com.br (HELO apus.netpar.com.br) (189.125.104.100)",
         ("apus.netpar.com.br", "c.netpar.com.br", "189.125.104.100")),
        ("unknown (HELO ) (185.137.84.106)", (None, "unknown", "185.137.84.106")),
        # Exim: rDNS first, helo= in a comment; IP literal followed by a port.
        ("04d930f1.lyeo00hp.moneytrack.top ([127.0.0.1]:8615 helo=lyeo00hp.moneytrack.top)",
         ("lyeo00hp.moneytrack.top", "04d930f1.lyeo00hp.moneytrack.top", "127.0.0.1")),
        # Exim without rDNS: the first token is the IP literal.
        ("[204.245.199.98] (helo=zinfandel.lacita.com)",
         ("zinfandel.lacita.com", None, "204.245.199.98")),
        # An IP literal attached to an address is not preceded by an rDNS name.
        ("unknown (HELO ljhw) (zyb@sgis.com.cn@[223.152.177.168])",
         ("ljhw", "unknown", "223.152.177.168")),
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
    # True when the header states TLS; None (not stated), never False.
    assert [h.tls for h in _hops("gmail.eml")] == [True, True, None]  # ESMTPSA, ESMTPS, SMTP
    assert [h.tls_evidence for h in _hops("gmail.eml")][:2] == ["with ESMTPSA", "with ESMTPS"]
    assert [h.tls for h in _hops("postfix.eml")] == [None, True, None]
    # Exchange: cipher comment in "with"; hop 4 is "with HTTPS".
    assert all(h.tls for h in _hops("o365_exchange.eml"))
    # Cisco "ESMTP/TLS/<cipher>".
    assert [h.tls for h in _hops("thirdparty/mailparser_mail_test_17.eml")] == [
        None, None, True, None,
    ]


def test_tls_comment_must_name_protocol_or_cipher():
    entry = {"from": "a.example (a.example [192.0.2.1])", "by": "b.example", "with": "SMTP",
             "hop": 1, "delay": 0}
    raw = "from a.example (a.example [192.0.2.1]) by b.example (no cipher negotiated) with SMTP"
    [hop] = build_hops([entry], [raw])
    assert (hop.tls, hop.tls_evidence) == (None, None)
    raw = "from a by b (using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384) with ESMTP"
    [hop] = build_hops([{**entry, "with": "ESMTP"}], [raw])
    assert hop.tls is True
    assert hop.tls_evidence == "(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384)"
    raw = "from a by b with esmtp (Cipher TLSv1:DES-CBC3-SHA:168) (Exim 3.35 #1)"  # Exim 3
    [hop] = build_hops([{**entry, "with": "esmtp"}], [raw])
    assert hop.tls_evidence == "(Cipher TLSv1:DES-CBC3-SHA:168)"


def test_tls_explicitly_not_used_and_contradiction():
    entry = {"from": "a.example", "by": "b.example", "with": "SMTP", "hop": 1, "delay": 0}
    raw = ('from a.example ([192.0.2.1] "HELO a.example" smtp-auth: <none> TLS-CIPHER: <none>)'
           " by b.example with SMTP")
    [hop] = build_hops([entry], [raw])
    assert hop.tls is False
    assert hop.tls_evidence == '([192.0.2.1] "HELO a.example" smtp-auth: <none> TLS-CIPHER: <none>)'
    # A TLS protocol type and a no-TLS comment contradict each other: tls is null, both kept.
    [hop] = build_hops([{**entry, "with": "ESMTPS"}], [raw.replace("with SMTP", "with ESMTPS")])
    assert hop.tls is None
    assert hop.tls_evidence.startswith("with ESMTPS; (")


def test_weekday_contradicting_date_is_flagged():
    # 22 Aug 2002 was a Thursday; "0102" is the year 102, which the weekday contradicts.
    entry = {"from": "a", "by": "b", "date": "Thu, 22 Aug 0102 23:36:23 -0300", "date_utc": None,
             "hop": 1, "delay": 0}
    later = {"from": "b", "by": "c", "date": "Thu, 22 Aug 2002 23:40:00 -0300", "date_utc": None,
             "hop": 2, "delay": 0}
    hops = build_hops([entry, later], ["r2", "r1"])
    assert RECEIVED_DATE_WEEKDAY_MISMATCH in hops[0].parse_errors
    assert RECEIVED_DATE_WEEKDAY_MISMATCH not in hops[1].parse_errors
    assert hops[1].delay_s is None  # the previous hop's instant is contradicted
    assert not weekday_contradicts("Thu, 22 Aug 2002 23:36:23 -0300")
    assert weekday_contradicts("Mon, 1 Jan 2020 10:11:12 +0000")  # 1 Jan 2020 was a Wednesday
    assert weekday_contradicts("Thu Aug 22 23:36:23 2003")  # asctime layout
    assert not weekday_contradicts("1 Jan 2020 10:11:12 +0000")  # no weekday


def test_ip_in_nonstandard_position_is_flagged():
    entry = {"from": "boggle.example [203.0.113.9]", "by": "b.example", "hop": 1, "delay": 0}
    [hop] = build_hops([entry], ["r1"])
    assert hop.from_ip is None
    assert RECEIVED_FROM_IP_NONSTANDARD in hop.parse_errors


def test_from_comments_kept():
    entry = {"from": "host.example (host.example [192.0.2.81] (may be forged))", "by": "b",
             "hop": 1, "delay": 0}
    [hop] = build_hops([entry], ["r1"])
    assert hop.from_comments == ["host.example [192.0.2.81] (may be forged)"]


def test_hop_raw_keeps_8bit_bytes():
    parsed = parse_message(
        b"Received: from caf\xe9.example ([192.0.2.1]) by b.example; Wed, 1 Jan 2020 10:11:12 +0000"
        b"\n\n"
    )
    [hop] = hops_from_parsed(parsed)
    assert "\udce9" in hop.raw and "�" not in hop.raw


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
    # The only ";" before the date is inside the unclosed comment, so the position of the date is
    # not defined and no date is read.
    assert (hops[1].timestamp_raw, hops[1].timestamp) == (None, None)
    assert [h.delay_s for h in hops] == [None, None, None]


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
        # RFC 5322 section 4.3: 2-digit years 00-49 are 20yy, 50-99 are 19yy; 3 digits add 1900.
        ("1 Jul 49 10:52:37 +0000", datetime(2049, 7, 1, 10, 52, 37, tzinfo=UTC)),
        ("1 Jul 50 10:52:37 +0000", datetime(1950, 7, 1, 10, 52, 37, tzinfo=UTC)),
        ("Tue, 1 Jul 68 10:52:37 +0000", datetime(1968, 7, 1, 10, 52, 37, tzinfo=UTC)),
        ("Wed, 27 Jun 99 04:11 GMT", datetime(1999, 6, 27, 4, 11, tzinfo=UTC)),
        ("Tue, 1 Jul 103 10:52:37 +0000", datetime(2003, 7, 1, 10, 52, 37, tzinfo=UTC)),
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
    # MM/DD/YYYY is not RFC 5322 date-time syntax.
    assert hops[0].parse_errors == [RECEIVED_DATE_NO_ZONE, RECEIVED_DATE_NONSTANDARD]
    assert hops[0].timestamp == datetime(2002, 8, 22, 13, 51, 37)
    assert hops[1].parse_errors == []
    assert hops[1].delay_s is None


@pytest.mark.parametrize(
    ("date", "timestamp", "errors"),
    [
        # An alphabetic zone whose meaning is not known states no offset.
        ("Thu, 10 Jul 1997 14:53:31 A", datetime(1997, 7, 10, 14, 53, 31),
         [RECEIVED_DATE_UNKNOWN_ZONE]),
        ("Thu, 10 Jul 1997 14:53:31 ZZZZ", datetime(1997, 7, 10, 14, 53, 31),
         [RECEIVED_DATE_UNKNOWN_ZONE, RECEIVED_DATE_NONSTANDARD]),
        # An invalid numeric zone states no offset: email.utils would read "+5" as +00:05.
        ("Tue, 1 Jul 2003 10:52:37 +5", datetime(2003, 7, 1, 10, 52, 37),
         [RECEIVED_DATE_INVALID_ZONE, RECEIVED_DATE_NONSTANDARD]),
        ("Tue, 1 Jul 2003 10:52:37 +530", datetime(2003, 7, 1, 10, 52, 37),
         [RECEIVED_DATE_INVALID_ZONE, RECEIVED_DATE_NONSTANDARD]),
        # Text after a valid zone: the date is accepted and flagged.
        ("Tue, 1 Jul 2003 10:52:37 +0200 foo-bar", datetime(2003, 7, 1, 8, 52, 37, tzinfo=UTC),
         [RECEIVED_DATE_NONSTANDARD]),
        ("Tue, 1 Jul 2003 10:52:37 -0800 (PST)", datetime(2003, 7, 1, 18, 52, 37, tzinfo=UTC), []),
        # asctime layout: the year follows the time and the zone follows the year.
        ("Fri Feb 07 10:18:12 2003 -0800", datetime(2003, 2, 7, 18, 18, 12, tzinfo=UTC),
         [RECEIVED_DATE_NONSTANDARD]),
        ("Sun Nov 13 14:50:12 2005", datetime(2005, 11, 13, 14, 50, 12),
         [RECEIVED_DATE_NO_ZONE, RECEIVED_DATE_NONSTANDARD]),
        # An offset written with a colon and a 12-hour time each have 1 meaning.
        ("Mon, 02 Sep 2002 01:07:29 -08:00", datetime(2002, 9, 2, 9, 7, 29, tzinfo=UTC),
         [RECEIVED_DATE_NONSTANDARD]),
        ("Mon, 22 Jul 2002 2:00:11 PM +0200", datetime(2002, 7, 22, 12, 0, 11, tzinfo=UTC),
         [RECEIVED_DATE_NONSTANDARD]),
        ("Mon, 22 Jul 2002 12:30:00 AM +0000", datetime(2002, 7, 22, 0, 30, tzinfo=UTC),
         [RECEIVED_DATE_NONSTANDARD]),
        # A 3-digit offset has no single meaning (-04:00 or -00:40).
        ("Wed, 27 Jun 2001 03:36:25 -400", datetime(2001, 6, 27, 3, 36, 25),
         [RECEIVED_DATE_INVALID_ZONE, RECEIVED_DATE_NONSTANDARD]),
        # Zone names that RFC 5322 does not define.
        ("Fri, 06 Sep 2002 11:24:17 BST", datetime(2002, 9, 6, 11, 24, 17),
         [RECEIVED_DATE_UNKNOWN_ZONE, RECEIVED_DATE_NONSTANDARD]),
    ],
)
def test_zone_rules(date, timestamp, errors):
    # date_utc is the value mail-parser gives; for "+5" it applies the email.utils offset.
    entry = {"from": "a.example", "by": "b.example", "date": date, "date_utc": None, "hop": 1,
             "delay": 0}
    [hop] = build_hops([entry], ["r1"])
    assert hop.timestamp == timestamp
    assert (hop.timestamp.tzinfo is None) == (timestamp.tzinfo is None)
    assert hop.parse_errors == errors


def test_invalid_zone_overrides_mailparser_date_utc():
    entry = {"from": "a.example", "by": "b.example", "date": "Tue, 1 Jul 2003 10:52:37 +5",
             "date_utc": "2003-07-01T10:47:37+00:00", "hop": 1, "delay": 0}
    [hop] = build_hops([entry], ["r1"])
    assert hop.timestamp == datetime(2003, 7, 1, 10, 52, 37)
    assert hop.timestamp.tzinfo is None
