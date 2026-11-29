"""The public library API exported by ``mailhdr``."""

import json
import logging
import subprocess
import sys

import pytest

import mailhdr
from conftest import FIXTURES
from mailhdr import (
    LoaderError,
    MboxSplit,
    analyze_bytes,
    iter_reports,
    iter_reports_bytes,
    report_to_dict,
    report_to_json,
)
from mailhdr.analyze import analyze
from mailhdr.loader import is_mbox, iter_parsed_sources

EML_FIXTURES = sorted(FIXTURES.glob("*.eml")) + sorted((FIXTURES / "thirdparty").glob("*.eml"))
MBOX_FIXTURES = sorted(FIXTURES.glob("*.mbox"))
# .eml fixtures that are not mbox-formatted (cpython_msg_25.eml starts with a "From " line).
SINGLE_FIXTURES = [p for p in EML_FIXTURES if not is_mbox(p.read_bytes())]


def _reference_reports(path, mbox_split=MboxSplit.STRICT):
    """The reports built by the internal pipeline the CLI used before the API existed."""
    return [
        analyze(s.source_id, parsed, s.mbox_from_line, s.mbox_offset)
        for s, parsed in iter_parsed_sources(str(path), mbox_split)
    ]


def test_all_names_resolve():
    for name in mailhdr.__all__:
        assert getattr(mailhdr, name) is not None, name


@pytest.mark.parametrize("path", SINGLE_FIXTURES, ids=lambda p: p.name)
def test_analyze_bytes_matches_internal_pipeline(path):
    [expected] = _reference_reports(path)
    assert analyze_bytes(path.read_bytes(), source=str(path)) == expected


def test_analyze_bytes_default_source():
    report = analyze_bytes((FIXTURES / "gmail.eml").read_bytes())
    assert report.source == "<bytes>"
    assert report.mbox_from_line is None and report.mbox_offset is None


@pytest.mark.parametrize("mode", list(MboxSplit))
@pytest.mark.parametrize("path", MBOX_FIXTURES + EML_FIXTURES, ids=lambda p: p.name)
def test_iter_reports_matches_internal_pipeline(path, mode):
    assert list(iter_reports(path, mode)) == _reference_reports(path, mode)


def test_iter_reports_accepts_path_and_str():
    path = FIXTURES / "sample.mbox"
    from_path = [r.source for r in iter_reports(path)]
    assert from_path == [r.source for r in iter_reports(str(path))]
    assert from_path == [f"{path}#{n}" for n in range(1, 9)]


@pytest.mark.parametrize("mode", list(MboxSplit))
@pytest.mark.parametrize("path", MBOX_FIXTURES, ids=lambda p: p.name)
def test_iter_reports_bytes_matches_file(path, mode):
    from_file = list(iter_reports(path, mode))
    from_bytes = list(iter_reports_bytes(path.read_bytes(), str(path), mode))
    assert from_bytes == from_file


def test_iter_reports_bytes_source_numbering():
    data = (FIXTURES / "unescaped_from.mbox").read_bytes()
    sources = [r.source for r in iter_reports_bytes(data)]
    assert sources == [f"<bytes>#{n}" for n in range(1, len(sources) + 1)]
    assert len(sources) == len(list(iter_reports(FIXTURES / "unescaped_from.mbox")))


def test_iter_reports_bytes_single_message():
    [report] = iter_reports_bytes((FIXTURES / "gmail.eml").read_bytes(), "msg")
    assert report.source == "msg"


def test_iter_reports_missing_file_raises():
    with pytest.raises(LoaderError, match="does_not_exist.eml"):
        list(iter_reports(FIXTURES / "does_not_exist.eml"))


@pytest.mark.parametrize("path", MBOX_FIXTURES + EML_FIXTURES, ids=lambda p: p.name)
def test_report_to_dict_equals_parsed_json(path):
    for report in iter_reports(path):
        as_dict = report_to_dict(report)
        assert json.loads(report_to_json(report)) == as_dict
        assert json.dumps(as_dict, ensure_ascii=True) == report_to_json(report)


def test_library_does_not_configure_mailparser_logging():
    logger = logging.getLogger("mailparser")
    before = logger.level
    list(iter_reports(FIXTURES / "sample.mbox"))
    assert logger.level == before


def test_python_m_mailhdr_version():
    proc = subprocess.run(
        [sys.executable, "-m", "mailhdr", "--version"], capture_output=True, text=True
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == f"mailhdr {mailhdr.__version__}"
