import subprocess
import sys

from conftest import FIXTURES
from mailhdr.cli import EXIT_ERROR, EXIT_OK, main


def test_help_exits_zero(capsys):
    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    assert "--mbox-split" in capsys.readouterr().out


def test_skeleton_lists_mbox_messages(capsys):
    assert main([str(FIXTURES / "unescaped_from.mbox")]) == EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 2
    assert lines[0].endswith("#1\t<msg1@example.com>")


def test_missing_input_exit_2(capsys):
    assert main([str(FIXTURES / "does_not_exist.eml")]) == EXIT_ERROR
    assert "does_not_exist.eml" in capsys.readouterr().err


def test_usage_error_exit_2():
    try:
        main(["-f", "xml", str(FIXTURES / "gmail.eml")])
    except SystemExit as exc:
        assert exc.code == 2


def test_mailparser_warnings_suppressed():
    proc = subprocess.run(
        [sys.executable, "-m", "mailhdr.cli", *map(str, sorted(FIXTURES.rglob("*.eml")))],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "not handled" not in proc.stderr
