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
