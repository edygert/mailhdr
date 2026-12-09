import io
import sys
from pathlib import Path

import pytest

from conftest import FIXTURES
from mailhdr.loader import (
    LoaderError,
    MboxSplit,
    header_fields,
    is_mbox,
    iter_messages,
    iter_parsed,
    parse_message,
    split_mbox_strict,
)

SYNTHETIC_EML = sorted(FIXTURES.glob("*.eml"))
THIRDPARTY_EML = sorted((FIXTURES / "thirdparty").glob("*.eml"))


def test_fixture_set_present():
    assert len(SYNTHETIC_EML) == 8
    assert len(THIRDPARTY_EML) == 7


@pytest.mark.parametrize("path", SYNTHETIC_EML, ids=lambda p: p.name)
def test_eml_yields_one_message(path: Path):
    msgs = list(iter_messages(str(path)))
    assert len(msgs) == 1
    source_id, raw = msgs[0]
    assert source_id == str(path)
    assert raw == path.read_bytes()


@pytest.mark.parametrize("path", THIRDPARTY_EML, ids=lambda p: p.name)
def test_thirdparty_eml_yields_one_message(path: Path):
    assert len(list(iter_messages(str(path)))) == 1


def test_sample_mbox_strict_matches_stdlib():
    path = str(FIXTURES / "sample.mbox")
    strict = list(iter_messages(path))
    stdlib = list(iter_messages(path, MboxSplit.STDLIB))
    assert len(strict) == 8
    assert [s for s, _ in strict] == [f"{path}#{n}" for n in range(1, 9)]
    assert [r for _, r in strict] == [r for _, r in stdlib]


def test_sample_mbox_messages_match_eml_fixtures():
    eml_bytes = {p.read_bytes().rstrip(b"\n") for p in SYNTHETIC_EML}
    for _, raw in iter_messages(str(FIXTURES / "sample.mbox")):
        assert raw.rstrip(b"\n") in eml_bytes


def test_unescaped_from_strict_vs_stdlib():
    path = str(FIXTURES / "unescaped_from.mbox")
    strict = list(iter_messages(path, "strict"))
    stdlib = list(iter_messages(path, "stdlib"))
    assert len(strict) == 2
    assert len(stdlib) == 3
    assert b"From first light" in strict[0][1]
    assert b"End of notes." in strict[0][1]
    assert strict[1][1].startswith(b"Received: from mx3.example.org")


def test_unescaped_from_parsed_message_ids():
    path = str(FIXTURES / "unescaped_from.mbox")
    ids = [p.message_id for _, _, p in iter_parsed(path)]
    assert ids == ["<msg1@example.com>", "<msg2@example.org>"]


def test_separator_requires_preceding_empty_line():
    data = (
        b"From a@example.com Fri Nov 27 10:00:00 2026\n"
        b"Subject: one\n"
        b"\n"
        b"body\n"
        b"From b@example.com Fri Nov 27 10:00:00 2026\n"
        b"Subject: not a separator\n"
    )
    assert len(list(split_mbox_strict(data))) == 1


def test_communigate_separator_and_crlf():
    data = (
        b"From <>(S_-000000000001) 27-11-2026_10:00:00_\r\n"
        b"Subject: one\r\n\r\nbody\r\n\r\n"
        b"From <>(S_-000000000002) 27-11-2026_10:00:01_\r\n"
        b"Subject: two\r\n\r\nbody\r\n"
    )
    msgs = list(split_mbox_strict(data))
    assert msgs == [b"Subject: one\r\n\r\nbody\r\n", b"Subject: two\r\n\r\nbody\r\n"]


def test_from_line_without_header_is_single_message():
    data = b"From the desk of the editor\nnot a header line\n"
    assert not is_mbox(data)


def test_stdin(monkeypatch):
    data = (FIXTURES / "sample.mbox").read_bytes()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    msgs = list(iter_messages("-"))
    assert len(msgs) == 8
    assert msgs[0][0] == "-#1"


def test_stdin_stdlib(monkeypatch):
    data = (FIXTURES / "unescaped_from.mbox").read_bytes()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    assert len(list(iter_messages("-", "stdlib"))) == 3


def test_missing_file():
    with pytest.raises(LoaderError):
        list(iter_messages(str(FIXTURES / "does_not_exist.eml")))


def test_empty_file(tmp_path):
    path = tmp_path / "empty.eml"
    path.write_bytes(b"")
    with pytest.raises(LoaderError, match=r"empty input \(0 bytes\)"):
        list(iter_messages(str(path)))


def test_empty_stdin(monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"")))
    with pytest.raises(LoaderError, match=r"^-: empty input \(0 bytes\)$"):
        list(iter_messages("-"))


def test_invalid_mode():
    with pytest.raises(ValueError):
        list(iter_messages(str(FIXTURES / "gmail.eml"), "bogus"))


def test_header_fields_keep_value_as_written():
    raw = (
        b"X-Two:  <a@example.org>\r\n"
        b"X-Fold: \r\n \t0-0-0\r\n"
        b"X-Empty:\r\n"
        b"Subject: a\r\n b\r\n"
        b"\r\nbody\r\n"
    )
    assert header_fields(raw, parse_message(raw)) == [
        ("X-Two", "  <a@example.org>"),
        ("X-Fold", " \r\n \t0-0-0"),
        ("X-Empty", ""),
        ("Subject", " a\r\n b"),
    ]


def test_header_fields_fall_back_to_raw_items_when_fields_differ():
    raw = b"Subject: a\n\nbody\n"
    other = parse_message(b"Subject: b\n\nbody\n")
    assert header_fields(raw, other) == [("Subject", "b")]
