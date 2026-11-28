"""Corpus tests: the full analysis over every message of each external corpus.

Each test reads 1 subdirectory of ``$MAILHDR_CORPUS_DIR`` and is skipped when that variable is
unset (``conftest.py``) or when the subdirectory is absent. Each test asserts:

- 0 unhandled exceptions from ``analyze()``,
- the message count recorded in ``docs/evaluation.md``,
- a Received parse rate (``Hop`` objects without the ``received_unparsed`` parse error, divided
  by the number of ``Received`` headers) at or above the mail-parser 4.12.0 baseline recorded in
  ``docs/evaluation.md``.

Files that are not messages are excluded: the corpus license files, the spamassassin
``.tar.bz2`` archives, and the spamassassin ``cmds`` files.
"""

from __future__ import annotations

import traceback
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from conftest import corpus_dir
from mailhdr.analyze import analyze
from mailhdr.hops import RECEIVED_UNPARSED
from mailhdr.loader import iter_parsed

_NOT_MESSAGES = frozenset({"LICENSE", "LICENSE.txt", "cmds"})


@dataclass(frozen=True)
class CorpusExpectation:
    subdir: str
    messages: int
    baseline_parse_rate: float


# Values from docs/evaluation.md, "Corpus results".
CORPORA = [
    CorpusExpectation("spamassassin", 6_047, 0.9997),
    CorpusExpectation("nazario", 1_322, 0.9995),
    CorpusExpectation("phishing_pot", 500, 1.0000),
]


@dataclass
class CorpusResult:
    messages: int = 0
    received_headers: int = 0
    parsed_hops: int = 0
    exceptions: list[str] = field(default_factory=list)

    @property
    def parse_rate(self) -> float:
        return self.parsed_hops / self.received_headers if self.received_headers else 1.0


def _message_files(root: Path) -> list[Path]:
    return sorted(
        p
        for p in root.rglob("*")
        if p.is_file() and p.name not in _NOT_MESSAGES and not p.name.endswith(".tar.bz2")
    )


def run_corpus(root: Path) -> CorpusResult:
    result = CorpusResult()
    for path in _message_files(root):
        for source_id, _raw, parsed in iter_parsed(str(path)):
            result.messages += 1
            try:
                report = analyze(source_id, parsed)
            except Exception:  # noqa: BLE001 - every exception is counted and reported
                result.exceptions.append(f"{source_id}: {traceback.format_exc(limit=3)}")
                continue
            result.received_headers += sum(
                1 for name, _value in report.headers_raw if name.lower() == "received"
            )
            result.parsed_hops += sum(
                1 for hop in report.hops if RECEIVED_UNPARSED not in hop.parse_errors
            )
    return result


@pytest.mark.corpus
@pytest.mark.parametrize("expected", CORPORA, ids=[c.subdir for c in CORPORA])
def test_corpus(expected: CorpusExpectation) -> None:
    base = corpus_dir()
    assert base is not None  # conftest skips corpus tests when MAILHDR_CORPUS_DIR is unset
    root = base / expected.subdir
    if not root.is_dir():
        pytest.skip(f"{root} is absent")

    result = run_corpus(root)
    print(
        f"{expected.subdir}: {result.messages} messages, {result.received_headers} Received "
        f"headers, {result.parsed_hops} parsed hops, parse rate {result.parse_rate:.4f}"
    )

    assert result.exceptions == []
    assert result.messages == expected.messages
    # The baselines are recorded to 4 decimal places (spamassassin 32,577 / 32,588 = 0.99966...
    # is recorded as 0.9997), so the measured rate is rounded to 4 places before comparison.
    assert round(result.parse_rate, 4) >= expected.baseline_parse_rate
