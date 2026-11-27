"""Shared pytest configuration.

Tests marked ``@pytest.mark.corpus`` read real-mail corpora from ``$MAILHDR_CORPUS_DIR`` and are
skipped when that variable is unset.
"""

import os
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


def corpus_dir() -> Path | None:
    value = os.environ.get("MAILHDR_CORPUS_DIR")
    return Path(value).expanduser() if value else None


def pytest_collection_modifyitems(config, items):
    if corpus_dir() is not None:
        return
    skip = pytest.mark.skip(reason="MAILHDR_CORPUS_DIR is not set")
    for item in items:
        if "corpus" in item.keywords:
            item.add_marker(skip)


@pytest.fixture
def fixtures() -> Path:
    return FIXTURES
