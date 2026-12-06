"""NEXT 602: stop per-item test-file growth.

tests/test_next_files.txt freezes the names of the per-item test_next*.py files that existed
at the freeze base (09375964, 223 files). A new per-item test belongs in the feature's
existing test file (parametrize), not in a new test_nextNNN file; a listed file that is
deleted or renamed must lose its line. This module only lists files: it imports none of
them, so it is fast and triggers none of their side effects.
"""
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
FROZEN_LIST = TESTS_DIR / "test_next_files.txt"
NEW_FILE_HINT = (
    "put the test in the feature's existing test file (parametrize), "
    "not a new test_nextNNN file (NEXT 602)"
)
STALE_LINE_HINT = "delete its line from tests/test_next_files.txt"


def _frozen_names():
    """The names listed in tests/test_next_files.txt, blank lines ignored."""
    text = FROZEN_LIST.read_text(encoding="utf-8")
    return {line.strip() for line in text.splitlines() if line.strip()}


def _present_names():
    """The per-item test files currently in tests/, by name."""
    return {path.name for path in TESTS_DIR.glob("test_next*.py")}


def test_no_new_test_next_file():
    added = sorted(_present_names() - _frozen_names())
    assert not added, "new per-item test file(s): " + ", ".join(added) + ". " + NEW_FILE_HINT


def test_no_listed_test_next_file_is_missing():
    missing = sorted(_frozen_names() - _present_names())
    assert not missing, "listed test_next file(s) no longer exist: " + ", ".join(missing) + ". " + STALE_LINE_HINT
