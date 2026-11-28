from ipaddress import ip_address

import pytest

from conftest import FIXTURES
from mailhdr.analyze import analyze
from mailhdr.artifacts import (
    EMAIL,
    HOSTNAME,
    IP,
    MAILER,
    URL,
    classify_ip,
    extract_artifacts,
    find_emails,
    find_ips,
    find_urls,
    url_query_params,
)
from mailhdr.loader import iter_parsed
from mailhdr.model import IpClass


def _fixture(name):
    [(source, _, parsed)] = list(iter_parsed(str(FIXTURES / name)))
    return analyze(source, parsed)


@pytest.mark.parametrize(
    ("addr", "cls"),
    [
        ("8.8.8.8", IpClass.GLOBAL),
        ("2603:10b6:5:1c0::12", IpClass.GLOBAL),
        ("10.0.0.1", IpClass.PRIVATE),
        ("100.64.1.1", IpClass.PRIVATE),
        ("fd00::1", IpClass.PRIVATE),
        ("127.0.0.1", IpClass.LOOPBACK),
        ("::1", IpClass.LOOPBACK),
        ("169.254.1.1", IpClass.LINK_LOCAL),
        ("fe80::1", IpClass.LINK_LOCAL),
        ("192.0.2.1", IpClass.DOCUMENTATION),
        ("2001:db8::1", IpClass.DOCUMENTATION),
        ("240.0.0.1", IpClass.RESERVED),
        ("224.0.0.1", IpClass.RESERVED),
        ("::ffff:10.0.0.1", IpClass.PRIVATE),
    ],
)
def test_classify_ip(addr, cls):
    assert classify_ip(ip_address(addr)) is cls


def test_find_ips_validates_and_handles_literals():
    text = (
        "from x ([IPv6:2001:db8::1] [192.0.2.7]) id 15.20.8158.17; 14:02:11 +0000; "
        "999.1.1.1 1.2.3.4.5 CIP:203.0.113.40;"
    )
    assert [str(a) for a in find_ips(text)] == ["192.0.2.7", "203.0.113.40", "2001:db8::1"]


def test_find_emails_strips_property_keys_and_keeps_verp():
    text = (
        "spf=pass smtp.mailfrom=a@example.org; dkim=pass header.i=@example.org; "
        "envelope-from=b@example.org; c bounces+u=example.net@lists.example.com"
    )
    assert list(find_emails(text)) == [
        "a@example.org",
        "b@example.org",
        "bounces+u=example.net@lists.example.com",
    ]


def test_find_urls_trims_trailing_punctuation():
    text = "<https://unsub.example.com/u?id=1>, (see http://example.org/a_(b)). ftp://f.example.net."
    assert list(find_urls(text)) == [
        "https://unsub.example.com/u?id=1",
        "http://example.org/a_(b)",
        "ftp://f.example.net",
    ]


def test_url_query_params_as_written_and_percent_decoded():
    url = ("https://t.example.com/r?u=https%3A%2F%2Fevil.example.net%2Fp%3Fx%3D1&q=a+b"
           "&flag&empty=&&u=2&n%C3%A9=%E9#frag?no=1")
    assert [(p.name, p.value, p.name_decoded, p.value_decoded)
            for p in url_query_params(url)] == [
        ("u", "https%3A%2F%2Fevil.example.net%2Fp%3Fx%3D1", "u", "https://evil.example.net/p?x=1"),
        ("q", "a+b", "q", "a+b"),  # "+" is not a space under RFC 3986
        ("flag", None, "flag", None),
        ("empty", "", "empty", ""),
        ("u", "2", "u", "2"),  # repeated name kept, in URL order
        ("n%C3%A9", "%E9", "né", "\udce9"),  # 0xE9 alone is not UTF-8: surrogateescape
    ]
    assert url_query_params("https://example.com/p") == []
    assert url_query_params("https://example.com/p?") == []
    assert url_query_params("https://example.com/p#a?b=1") == []  # "?" inside the fragment


def test_url_artifact_carries_query_params_other_types_none():
    artifacts = extract_artifacts([("List-Unsubscribe", "<https://u.example.com/x?id=7&t=a%20b>")])
    [url] = [a for a in artifacts if a.type == URL]
    assert [(p.name, p.value_decoded) for p in url.query_params] == [("id", "7"), ("t", "a b")]
    assert all(a.query_params is None for a in artifacts if a.type != URL)


def test_dedup_per_message_keeps_first_source_and_client_header_first():
    headers = [
        ("Received", "from a.example.org ([192.0.2.55]) by B.Example.net; Tue, 10 Nov 2026"),
        ("Received", "from c.example.org ([192.0.2.55]) by b.example.net; Tue, 10 Nov 2026"),
        ("From", "Bob <Bob@Example.org>"),
        ("Reply-To", "Bob@example.ORG"),
        ("Cc", "bob@example.org"),
        ("X-Originating-IP", "[192.0.2.55]"),
        ("Message-ID", "<id1@b.example.net>"),
    ]
    artifacts = extract_artifacts(headers)
    keys = [(i.type, i.value) for i in artifacts]
    assert len(keys) == len(set(keys))
    ips = [i for i in artifacts if i.type == IP]
    assert [(i.value, i.source_header, i.ip_class, i.free_text) for i in ips] == [
        ("192.0.2.55", "X-Originating-IP", IpClass.DOCUMENTATION, False)
    ]
    # The domain compares case-insensitively; the local part (RFC 5321 section 2.4) exactly.
    emails = [i for i in artifacts if i.type == EMAIL]
    assert [(i.value, i.source_header) for i in emails] == [
        ("Bob@Example.org", "From"),
        ("bob@example.org", "Cc"),
    ]
    # Message-ID is a message identifier: its right side is a hostname, not an email address.
    assert ("hostname", "b.example.net") in keys
    assert not any(i.source_header == "Message-ID" and i.type == EMAIL for i in artifacts)


def test_fixture_artifacts_include_explicit_headers_and_hops():
    report = _fixture("o365_exchange.eml")
    by_type = {}
    for i in report.artifacts:
        by_type.setdefault(i.type, []).append(i)
    ips = {i.value: (i.source_header, i.ip_class) for i in by_type[IP]}
    assert ips["192.0.2.55"] == ("X-Originating-IP", IpClass.DOCUMENTATION)
    assert ips["203.0.113.40"][0] == "X-MS-Exchange-Organization-OriginalClientIPAddress"
    assert ips["10.167.243.152"] == ("Received", IpClass.PRIVATE)
    assert ips["2603:10b6:408:fe::8"] == ("Received", IpClass.GLOBAL)
    hosts = {i.value for i in by_type[HOSTNAME]}
    assert "smtp.example.com" in hosts
    assert "protection.outlook.example" in hosts

    gmail = _fixture("gmail.eml")
    assert [(i.value, i.source_header) for i in gmail.artifacts if i.type == MAILER] == [
        ("Thunderbird 128.4.0", "X-Mailer")
    ]
    spoofed = _fixture("spoofed.eml")
    assert not [i for i in spoofed.artifacts if i.type == URL]  # the URL is in the body, not a header


def test_key_prefix_removed_only_for_rfc_keys():
    text = ("smtp.mailfrom=a@example.org; envelope-from=b@example.org; "
            "bounce+7b1d.7419-jose=monkey.example@lists.example.net")
    assert list(find_emails(text)) == [
        "a@example.org",
        "b@example.org",
        "bounce+7b1d.7419-jose=monkey.example@lists.example.net",
    ]


def test_idn_tld_and_domain_literal_emails():
    assert list(find_emails("x@example.xn--p1ai y@[192.0.2.7]")) == [
        "x@example.xn--p1ai",
        "y@[192.0.2.7]",
    ]


def test_free_text_ip_is_flagged():
    headers = [
        ("X-Mailer-Info", "Version 4.2.0.58"),
        ("Received", "from a.example ([192.0.2.9]) by b.example; Tue, 10 Nov 2026"),
        ("Received-SPF", "pass client-ip=198.51.100.4;"),
        ("X-Note", "relay 198.51.100.4 and 203.0.113.5"),
    ]
    ips = {i.value: i.free_text for i in extract_artifacts(headers) if i.type == IP}
    # 198.51.100.4 is stated by client-ip=, so its free-text occurrence does not flag it.
    assert ips == {"4.2.0.58": True, "192.0.2.9": False, "198.51.100.4": False,
                   "203.0.113.5": True}
