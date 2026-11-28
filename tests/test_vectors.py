"""Third-party parser test vectors: header values with the parse that another parser expects.

Sources (see ``tests/fixtures/thirdparty/ATTRIBUTION.md``):

- stalwartlabs/mail-parser: ``stalwart_received.json`` (202 Received values),
  ``stalwart_date.json`` (84 dates), ``stalwart_address.json`` (141 address values). Each entry
  is ``{"header": value, "expected": parse or null}``.
- GMime: ``gmime_authentication_results_vectors.tsv`` (177 Authentication-Results values). Each
  line holds the base64 input, then GMime's canonical form and model snapshot, or ``-`` when GMime
  rejects the input.

The expected values record what the upstream parser returns; they are not a reference for
correct parsing. stalwart's expected values are snapshots of stalwart's own output, and some
of them are not the value the header states (for example month 13). Where ``mailhdr`` and an
expected value differ, ``mailhdr`` follows the RFCs and assigns no meaning that the header does
not clearly state.

For each set, 1 test asserts that every input is processed without an exception, and 1 test
counts the inputs on which ``mailhdr`` gives the same value as the expected value, for the
fields both parsers return. That count must equal the count recorded in the ``*_AGREEMENT``
constants (measured on 2026-11-27), so any change in parsing behavior on these inputs fails the
test until the recorded count is updated. ``docs/evaluation.md`` classifies every disagreement.
"""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

import pytest

from conftest import FIXTURES
from mailhdr.addresses import addresses_from_headers
from mailhdr.auth import auth_from_headers
from mailhdr.hops import hops_from_parsed, parse_date
from mailhdr.loader import parse_message
from mailhdr.model import Hop

THIRDPARTY = FIXTURES / "thirdparty"


class Agreement(NamedTuple):
    agreeing: int  # inputs on which mailhdr gives the expected value (measured 2026-11-27)
    compared: int  # inputs compared


RECEIVED_BY_AGREEMENT = Agreement(173, 178)
RECEIVED_FROM_IP_AGREEMENT = Agreement(81, 95)
RECEIVED_DATE_AGREEMENT = Agreement(169, 180)
DATE_VALID_AGREEMENT = Agreement(40, 71)
DATE_INVALID_AGREEMENT = Agreement(6, 13)
ADDRESS_AGREEMENT = Agreement(116, 141)
AR_METHOD_RESULT_AGREEMENT = Agreement(94, 94)


def _json(name: str) -> list[dict]:
    return json.loads((THIRDPARTY / name).read_text(encoding="utf-8"))


def _header_value(value: str) -> str:
    """The ``To`` value as a message parser reads it: up to the first line break that is not
    followed by a space or tab (RFC 5322 section 2.2.3), which ends the header field."""
    parsed = parse_message(b"To: " + value.encode("utf-8") + b"\n")
    return next(str(v) for name, v in parsed.message.raw_items() if name == "To")


def _hop(value: str) -> Hop:
    hops = hops_from_parsed(parse_message(b"Received: " + value.encode("utf-8") + b"\n"))
    assert len(hops) == 1
    return hops[0]


def _same_instant(ts: datetime | None, expected: dict) -> bool:
    """True when ``ts`` has a zone and equals stalwart's local date-time plus offset."""
    if ts is None or ts.tzinfo is None:
        return False
    sign = -1 if expected["tz_before_gmt"] else 1
    offset = sign * timedelta(hours=expected["tz_hour"], minutes=expected["tz_minute"])
    local = ts.astimezone(timezone(offset))
    fields = ("year", "month", "day", "hour", "minute", "second")
    return all(getattr(local, f) == expected[f] for f in fields)


def _stalwart_addresses(expected: list[dict] | None) -> list[str]:
    out: list[str] = []
    for item in expected or []:
        if "mailbox" in item:
            out.append(item["mailbox"].get("address"))
        elif "group" in item:
            out += [m.get("address") for m in item["group"].get("mailboxes") or []]
    return [a.lower() for a in out if a]


def _gmime_vectors() -> list[tuple[str, list[tuple[str, str]] | None]]:
    """``(input, [(method, result), ...])`` per line; the list is None when GMime rejects it."""
    vectors = []
    path = THIRDPARTY / "gmime_authentication_results_vectors.tsv"
    for line in path.read_text(encoding="ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        value = base64.b64decode(fields[0]).decode("utf-8", "surrogateescape")
        if fields[2] == "-":
            vectors.append((value, None))
            continue
        snap = [
            None if x == "-" else base64.b64decode(x).decode("utf-8", "surrogateescape")
            for x in base64.b64decode(fields[2]).decode("ascii").splitlines()
        ]
        # Snapshot layout (GMime tests/test-authentication-results.c): authserv-id, instance,
        # version, result count; per result: method, result, Office 365 authserv-id, version,
        # comment, reason, action, property count; per property: type, name, value.
        pos, results = 4, []
        for _ in range(int(snap[3])):
            results.append((snap[pos], snap[pos + 1]))
            pos += 8 + 3 * int(snap[pos + 7])
        vectors.append((value, results))
    return vectors


def test_vector_counts():
    assert len(_json("stalwart_received.json")) == 202
    assert len(_json("stalwart_date.json")) == 84
    assert len(_json("stalwart_address.json")) == 141
    assert len(_gmime_vectors()) == 177


# --- Received -------------------------------------------------------------------------------


def test_received_vectors_parse_without_exception():
    for vector in _json("stalwart_received.json"):
        _hop(vector["header"])


@pytest.mark.parametrize(
    ("field", "agreement"),
    [
        ("by", RECEIVED_BY_AGREEMENT),
        ("from_ip", RECEIVED_FROM_IP_AGREEMENT),
        ("date", RECEIVED_DATE_AGREEMENT),
    ],
)
def test_received_vectors_agreement(field, agreement):
    agree = compared = 0
    for vector in _json("stalwart_received.json"):
        expected = vector["expected"] or {}
        if expected.get(field) is None:
            continue
        hop = _hop(vector["header"])
        compared += 1
        if field == "by":
            want = expected["by"].get("Name") or expected["by"].get("IpAddr")
            agree += (hop.by_host or "").lower() == str(want).lower()
        elif field == "from_ip":
            agree += hop.from_ip is not None and str(hop.from_ip) == expected["from_ip"]
        else:
            agree += _same_instant(hop.timestamp, expected["date"])
    assert (agree, compared) == agreement


# --- Date -----------------------------------------------------------------------------------


def test_date_vectors_parse_without_exception():
    for vector in _json("stalwart_date.json"):
        parse_date(vector["header"].strip())


def test_date_vectors_agreement():
    valid = valid_agree = invalid = invalid_agree = 0
    for vector in _json("stalwart_date.json"):
        ts = parse_date(vector["header"].strip())
        if vector["expected"] is None:
            invalid += 1
            invalid_agree += ts is None
        else:
            valid += 1
            valid_agree += _same_instant(ts, vector["expected"])
    assert (valid_agree, valid) == DATE_VALID_AGREEMENT
    assert (invalid_agree, invalid) == DATE_INVALID_AGREEMENT


# --- Address --------------------------------------------------------------------------------


def test_address_vectors_parse_without_exception():
    for vector in _json("stalwart_address.json"):
        addresses_from_headers([("To", _header_value(vector["header"]))])


def test_address_vectors_agreement():
    agree = 0
    vectors = _json("stalwart_address.json")
    for vector in vectors:
        got = [
            a.address.lower()
            for a in addresses_from_headers([("To", _header_value(vector["header"]))])
            if a.address
        ]
        agree += got == _stalwart_addresses(vector["expected"])
    assert (agree, len(vectors)) == ADDRESS_AGREEMENT


# --- Authentication-Results -----------------------------------------------------------------


def test_authentication_results_vectors_parse_without_exception():
    for value, _expected in _gmime_vectors():
        auth_from_headers([("Authentication-Results", value)])


def test_authentication_results_vectors_agreement():
    agree = accepted = 0
    for value, expected in _gmime_vectors():
        if expected is None:
            continue
        accepted += 1
        results, _dkim = auth_from_headers([("Authentication-Results", value)])
        got = [(r.method.lower(), r.result.lower()) for r in results]
        agree += got == [(m.lower(), r.lower()) for m, r in expected]
    assert (agree, accepted) == AR_METHOD_RESULT_AGREEMENT
