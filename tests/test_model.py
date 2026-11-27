from dataclasses import asdict
from ipaddress import ip_address

from mailhdr.model import Finding, Hop, Report, Severity


def test_severity_order():
    assert sorted(Severity, key=lambda s: s.rank, reverse=True) == [
        Severity.HIGH,
        Severity.WARN,
        Severity.INFO,
    ]


def test_report_asdict():
    hop = Hop(index=1, raw="from a by b", from_ip=ip_address("192.0.2.1"))
    rep = Report(
        source="x.eml",
        hops=[hop],
        findings=[Finding(Severity.HIGH, "dmarc_fail", "recorded dmarc=fail")],
    )
    d = asdict(rep)
    assert d["hops"][0]["from_ip"] == ip_address("192.0.2.1")
    assert d["hops"][0]["parse_errors"] == []
    assert d["findings"][0]["severity"] == "high"
