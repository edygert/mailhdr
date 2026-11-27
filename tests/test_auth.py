from datetime import UTC, datetime

from conftest import FIXTURES
from mailhdr._tokens import split_top_level
from mailhdr.auth import (
    ARC_AUTHENTICATION_RESULTS,
    ARC_SEAL,
    AUTHENTICATION_RESULTS,
    RECEIVED_SPF,
    auth_from_headers,
    auth_from_parsed,
    parse_authentication_results,
    parse_dkim_signature,
    parse_received_spf,
)
from mailhdr.loader import iter_parsed


def _parsed(name):
    messages = list(iter_parsed(str(FIXTURES / name)))
    assert len(messages) == 1
    return messages[0][2]


def test_split_top_level_ignores_separators_in_comments_and_quotes():
    value = 'a=1 (x; y (z;)) ; b="p;q" ; c=3'
    assert split_top_level(value) == ["a=1 (x; y (z;)) ", ' b="p;q" ', " c=3"]


def test_ar_with_comments():
    value = (
        "mx.example.net (Postfix; 1.2);\n\tspf=pass (mx.example.net: domain of a@example.org"
        " designates 192.0.2.1 as permitted sender; checked) smtp.mailfrom=a@example.org"
    )
    [ar] = parse_authentication_results(value)
    assert ar.recorded_by == "mx.example.net"
    assert (ar.method, ar.result) == ("spf", "pass")
    assert ar.properties == {"smtp.mailfrom": "a@example.org"}
    assert "(mx.example.net: domain of" in ar.raw
    assert ar.verified is False


def test_ar_with_multiple_methods_reason_and_version():
    value = (
        'mx.example.net 1; dkim/1=FAIL reason="bad sig; really" header.d=example.biz '
        "header.s=s1; spf=softfail smtp.mailfrom=b@example.biz; dmarc=fail header.from=example.com"
    )
    results = parse_authentication_results(value)
    assert [(r.method, r.result) for r in results] == [
        ("dkim", "fail"),
        ("spf", "softfail"),
        ("dmarc", "fail"),
    ]
    assert {r.recorded_by for r in results} == {"mx.example.net"}
    assert results[0].reason == "bad sig; really"
    assert results[0].properties == {"header.d": "example.biz", "header.s": "s1"}
    assert all(r.source_header == AUTHENTICATION_RESULTS for r in results)


def test_ar_no_result_and_quoted_local_part():
    assert parse_authentication_results("mx.example.net; none") == []
    [ar] = parse_authentication_results('mx.example.net; spf=pass smtp.mailfrom="a b"@example.org')
    assert ar.properties["smtp.mailfrom"] == '"a b"@example.org'


def test_ar_without_authserv_id_exchange_online():
    results, _ = auth_from_parsed(_parsed("o365_exchange.eml"))
    ar = [r for r in results if r.source_header == AUTHENTICATION_RESULTS]
    assert [(r.method, r.result) for r in ar] == [
        ("spf", "pass"),
        ("dkim", "pass"),
        ("dmarc", "pass"),
        ("compauth", "pass"),
    ]
    assert all(r.recorded_by is None for r in ar)
    assert ar[2].properties == {"action": "none", "header.from": "example.com"}
    assert ar[3].reason == "100"


def test_ar_rfc2047_encoded_value():
    # "mx.example.net; spf=fail smtp.mailfrom=c@example.biz" split into 2 base64 encoded words.
    value = (
        "=?utf-8?B?bXguZXhhbXBsZS5uZXQ7IHNwZj1mYWls?=\r\n"
        " =?utf-8?B?IHNtdHAubWFpbGZyb209Y0BleGFtcGxlLmJpeg==?="
    )
    [ar] = parse_authentication_results(value)
    assert (ar.recorded_by, ar.method, ar.result) == ("mx.example.net", "spf", "fail")
    assert ar.properties == {"smtp.mailfrom": "c@example.biz"}
    assert ar.raw == value


def test_arc_with_2_instances():
    headers = [
        ("ARC-Seal", "i=2; a=rsa-sha256; t=1762791400; cv=pass; d=example.net; s=arc2; b=AAAA"),
        (
            "ARC-Authentication-Results",
            "i=2; mx2.example.net; arc=pass (i=1); dkim=pass header.d=example.org",
        ),
        ("ARC-Seal", "i=1; a=rsa-sha256; t=1762791342; cv=none;\n d=example.com; s=arc1; b=BBBB"),
        (
            "ARC-Authentication-Results",
            "i=1; mx1.example.com;\n spf=pass smtp.mailfrom=example.org",
        ),
    ]
    results, dkim = auth_from_headers(headers)
    assert dkim == []
    seals = [r for r in results if r.source_header == ARC_SEAL]
    assert [(s.arc_instance, s.result, s.recorded_by) for s in seals] == [
        (2, "pass", "mx2.example.net"),
        (1, "none", "mx1.example.com"),
    ]
    assert seals[1].properties == {
        "i": "1",
        "a": "rsa-sha256",
        "t": "1762791342",
        "d": "example.com",
        "s": "arc1",
    }
    aar = [r for r in results if r.source_header == ARC_AUTHENTICATION_RESULTS]
    assert [(r.arc_instance, r.recorded_by, r.method, r.result) for r in aar] == [
        (2, "mx2.example.net", "arc", "pass"),
        (2, "mx2.example.net", "dkim", "pass"),
        (1, "mx1.example.com", "spf", "pass"),
    ]


def test_arc_seal_authserv_id_from_aar_without_results():
    headers = [
        ("ARC-Seal", "i=1; a=rsa-sha256; t=1762791342; cv=none; d=example.com; s=arc1; b=BBBB"),
        ("ARC-Authentication-Results", "i=1; mx1.example.com"),
    ]
    results, _ = auth_from_headers(headers)
    [seal] = results
    assert (seal.source_header, seal.recorded_by) == (ARC_SEAL, "mx1.example.com")


def test_received_spf():
    spf = parse_received_spf(
        "Pass (mybox.example.org: domain of a@example.com designates 192.0.2.1 as permitted"
        ' sender)\n client-ip=192.0.2.1; envelope-from="a@example.com"; helo=foo.example.com;'
    )
    assert spf is not None
    assert (spf.source_header, spf.method, spf.result) == (RECEIVED_SPF, "spf", "pass")
    assert spf.recorded_by == "mybox.example.org"
    assert spf.properties == {
        "client-ip": "192.0.2.1",
        "envelope-from": "a@example.com",
        "helo": "foo.example.com",
    }
    receiver = parse_received_spf("softfail (comment) receiver=mx.example.net; client-ip=192.0.2.2")
    assert receiver is not None and receiver.recorded_by == "mx.example.net"
    assert parse_received_spf("   ") is None


def test_dkim_with_folded_b():
    sig = parse_dkim_signature(
        "v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=sel1;\r\n"
        "\tt=1762791340; x=1763396140; h=From : To:\r\n\tSubject;\r\n"
        "\tbh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;\r\n"
        "\tb=QUJDREVG\r\n\t R0hJSktM\r\n\t TU5PUFFS"
    )
    assert sig.tags["b"] == "QUJDREVGR0hJSktMTU5PUFFS"
    assert sig.version == "1"
    assert (sig.algorithm, sig.canonicalization) == ("rsa-sha256", "relaxed/relaxed")
    assert (sig.domain, sig.selector) == ("example.org", "sel1")
    assert sig.signed_at == datetime(2025, 11, 10, 16, 15, 40, tzinfo=UTC)
    assert sig.expires_at == datetime(2025, 11, 17, 16, 15, 40, tzinfo=UTC)
    assert sig.signed_headers == ["from", "to", "subject"]
    assert sig.from_signed is True
    assert sig.body_hash == "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
    assert sig.verified is False


def test_dkim_without_from_and_bad_timestamp():
    sig = parse_dkim_signature("v=1; d=example.biz; s=s1; t=notanumber; h=to:subject; b=Zm9v")
    assert sig.from_signed is False
    assert sig.signed_at is None and sig.expires_at is None


def test_spoofed_fixture():
    results, dkim = auth_from_parsed(_parsed("spoofed.eml"))
    assert [(r.method, r.result) for r in results] == [
        ("dkim", "fail"),
        ("spf", "softfail"),
        ("dmarc", "fail"),
    ]
    assert results[0].reason == "signature verification failed"
    [sig] = dkim
    assert sig.domain == "example.biz" and sig.from_signed is False


def test_gmail_fixture():
    results, dkim = auth_from_parsed(_parsed("gmail.eml"))
    counts = {}
    for r in results:
        counts[r.source_header] = counts.get(r.source_header, 0) + 1
        assert r.verified is False
    assert counts == {
        ARC_SEAL: 1,
        ARC_AUTHENTICATION_RESULTS: 3,
        RECEIVED_SPF: 1,
        AUTHENTICATION_RESULTS: 3,
    }
    assert len(dkim) == 1 and dkim[0].from_signed is True
