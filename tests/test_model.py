from dataclasses import asdict, fields
from ipaddress import ip_address

from mailhdr.model import Address, Hop, Report


def test_report_asdict():
    hop = Hop(index=1, raw="from a by b", from_ip=ip_address("192.0.2.1"))
    addr = Address(header="From", raw="<a@example.org>", address="a@example.org")
    rep = Report(source="x.eml", hops=[hop], addresses=[addr])
    d = asdict(rep)
    assert d["hops"][0]["from_ip"] == ip_address("192.0.2.1")
    assert d["hops"][0]["parse_errors"] == []
    assert d["addresses"][0]["address"] == "a@example.org"


def test_report_has_no_verdict_fields():
    assert {f.name for f in fields(Report)} == {
        "source",
        "message_ids",
        "subjects",
        "mbox_from_line",
        "mbox_offset",
        "hops",
        "auth",
        "dkim",
        "addresses",
        "artifacts",
        "headers_raw",
    }


def test_message_ids_comments_removed_and_all_kept():
    from mailhdr.analyze import message_ids

    headers = [
        ("Message-ID", "<a@example.org> (added by postmaster@example.org)"),
        ("Subject", "x"),
        ("Message-ID", " <b@example.org>"),
    ]
    assert message_ids(headers) == ["<a@example.org>", "<b@example.org>"]


def test_subjects_decoded_and_all_kept():
    from mailhdr.analyze import subjects
    from mailhdr.model import Subject

    encoded = "=?utf-8?Q?Opal=20on=20Mars=20=E2=80=93?=\r\n =?utf-8?B?IHdhdGVy?="
    unknown = "=?x-no-such-charset?Q?abc?= tail"
    headers = [
        ("Subject", encoded),
        ("Message-ID", "<a@example.org>"),
        ("subject", "plain\r\n folded"),
        ("Subject", unknown),
    ]
    assert subjects(headers) == [
        # Whitespace between 2 adjacent encoded words is removed (RFC 2047 section 6.2).
        Subject(raw=encoded, decoded="Opal on Mars – water"),
        Subject(raw="plain\r\n folded", decoded="plain folded"),
        # An encoded word that does not decode leaves no complete decoded text.
        Subject(raw=unknown, decoded=None),
    ]
    assert subjects([("Message-ID", "<a@example.org>")]) == []
