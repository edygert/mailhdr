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
        "message_id",
        "hops",
        "auth",
        "dkim",
        "addresses",
        "iocs",
        "headers_raw",
    }
