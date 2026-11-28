from conftest import FIXTURES
from mailhdr.addresses import addresses_from_headers, parse_address_header
from mailhdr.analyze import analyze
from mailhdr.loader import iter_parsed


def _fields(addresses):
    return [(a.header, a.display_name, a.address, a.local_part, a.domain) for a in addresses]


def test_spoofed_fixture_addresses():
    [(source, _, parsed)] = list(iter_parsed(str(FIXTURES / "spoofed.eml")))
    report = analyze(source, parsed)
    assert _fields(report.addresses) == [
        ("Return-Path", None, "bounce@example.biz", "bounce", "example.biz"),
        ("From", "security@example.com", "alerts@example.biz", "alerts", "example.biz"),
        ("Reply-To", None, "collect@example.info", "collect", "example.info"),
        ("To", None, "victim@example.net", "victim", "example.net"),
    ]
    assert report.addresses[1].raw == '"security@example.com" <alerts@example.biz>'


def test_multiple_mailboxes_and_group():
    raw = 'a@example.org, "Last, First" <b@example.net>,\n\tTeam: c@example.com;'
    assert _fields(parse_address_header("To", raw)) == [
        ("To", None, "a@example.org", "a", "example.org"),
        ("To", "Last, First", "b@example.net", "b", "example.net"),
        ("To", None, "c@example.com", "c", "example.com"),
    ]


def test_encoded_display_name_is_decoded():
    [a] = parse_address_header("From", "=?utf-8?Q?support=40example.com?= <x@Example.BIZ>")
    assert (a.display_name, a.address, a.domain) == ("support@example.com", "x@Example.BIZ", "Example.BIZ")


def test_null_return_path_and_unparseable_value():
    [rp] = parse_address_header("Return-Path", "<>")
    assert (rp.address, rp.domain) == ("", None)
    [u] = parse_address_header("To", "undisclosed-recipients:;")
    assert (u.address, u.raw) == (None, "undisclosed-recipients:;")


def test_lenient_fallback_for_values_strict_mode_rejects():
    [a] = parse_address_header("From", "security@example.com <service@example.com>")
    assert (a.display_name, a.address, a.domain, a.lenient) == (
        "security@example.com",
        "service@example.com",
        "example.com",
        True,
    )
    [b] = parse_address_header("Return-Path", "bounces+1-x@y=example.com@em.example.net")
    assert (b.address, b.local_part, b.domain, b.lenient) == (
        "bounces+1-x@y=example.com@em.example.net",
        "bounces+1-x@y=example.com",
        "em.example.net",
        True,
    )
    [c] = parse_address_header("To", '"p@q" <p@q@example.org>')
    assert (c.display_name, c.address, c.domain) == ("p@q", "p@q@example.org", "example.org")
    semi = parse_address_header("To", "a@example.org ; b@example.net")
    assert [(x.address, x.lenient) for x in semi] == [("a@example.org", True), ("b@example.net", True)]
    [ok] = parse_address_header("From", "Bob <bob@example.org>")
    assert ok.lenient is False


def test_only_address_headers_in_file_order():
    headers = [
        ("Subject", "a@example.org"),
        ("Resent-From", "r@example.org"),
        ("Message-ID", "<m@example.org>"),
        ("Sender", "s@example.org"),
    ]
    assert [a.header for a in addresses_from_headers(headers)] == ["Resent-From", "Sender"]
