"""Corpus tests: the full analysis over every message of each external corpus.

Each test reads 1 subdirectory of ``$MAILHDR_CORPUS_DIR`` and is skipped when that variable is
unset (``conftest.py``) or when the subdirectory is absent. ``scripts/fetch-corpora.sh``
downloads the corpora. Each test asserts:

- 0 unhandled exceptions from ``analyze()``,
- the message count, the ``Received`` header count, and the parsed-hop count (``Hop`` objects
  without the ``received_unparsed`` parse error) recorded in ``docs/evaluation.md``. The
  parsed-hop counts equal mail-parser 4.12.0's counts of Received headers it splits into
  clauses.

Files that are not messages are excluded: the corpus license files (``LICENSE``,
``LICENSE.txt``, ``COPYING``), the spamassassin ``.tar.bz2`` archives, and the spamassassin
``cmds`` files.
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

_NOT_MESSAGES = frozenset({"LICENSE", "LICENSE.txt", "COPYING", "cmds"})


@dataclass(frozen=True)
class CorpusCounts:
    messages: int
    received_headers: int
    parsed_hops: int


# Values from docs/evaluation.md, "Corpus results".
CORPORA = {
    "spamassassin": CorpusCounts(6_047, 32_588, 32_577),
    "nazario": CorpusCounts(1_322, 3_947, 3_945),
    "phishing_pot": CorpusCounts(500, 2_117, 2_117),
    "hunny": CorpusCounts(54, 0, 0),
}


@dataclass
class CorpusResult:
    messages: int = 0
    received_headers: int = 0
    parsed_hops: int = 0
    exceptions: list[str] = field(default_factory=list)

    def counts(self) -> CorpusCounts:
        return CorpusCounts(self.messages, self.received_headers, self.parsed_hops)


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
@pytest.mark.parametrize("subdir", list(CORPORA))
def test_corpus(subdir: str) -> None:
    base = corpus_dir()
    assert base is not None  # conftest skips corpus tests when MAILHDR_CORPUS_DIR is unset
    root = base / subdir
    if not root.is_dir():
        pytest.skip(f"{root} is absent")

    result = run_corpus(root)
    print(f"{subdir}: {result.counts()}")
    assert result.exceptions == []
    assert result.counts() == CORPORA[subdir]
