import json
import os
import subprocess
import sys
from pathlib import Path

from conftest import FIXTURES
from mailhdr.cli import EXIT_ERROR, EXIT_OK, main


def test_help_exits_zero(capsys):
    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    assert "--mbox-split" in capsys.readouterr().out


def test_missing_input_exit_2(capsys):
    assert main([str(FIXTURES / "does_not_exist.eml")]) == EXIT_ERROR
    assert "does_not_exist.eml" in capsys.readouterr().err


def test_missing_input_does_not_stop_later_inputs(capsys):
    rc = main(["-f", "jsonl", str(FIXTURES / "does_not_exist.eml"), str(FIXTURES / "gmail.eml")])
    assert rc == EXIT_ERROR
    lines = capsys.readouterr().out.splitlines()
    assert [json.loads(line)["source"] for line in lines] == [str(FIXTURES / "gmail.eml")]


def test_usage_error_exit_2():
    for fmt in ("xml", "csv", "json"):
        try:
            main(["-f", fmt, str(FIXTURES / "gmail.eml")])
        except SystemExit as exc:
            assert exc.code == 2
        else:
            raise AssertionError(f"-f {fmt} was accepted")


def test_mailparser_warnings_suppressed():
    proc = subprocess.run(
        [sys.executable, "-m", "mailhdr.cli", *map(str, sorted(FIXTURES.rglob("*.eml")))],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "not handled" not in proc.stderr


def test_text_gmail(capsys, monkeypatch):
    # A relative path keeps the source line under the 100-column limit, at which the text
    # report truncates it, wherever the checkout is.
    monkeypatch.chdir(FIXTURES)
    assert main(["gmail.eml"]) == EXIT_OK
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[:2] == ["=" * 100, "gmail.eml"]
    assert "  Message-ID  <CAF1a2b3c4d5e6f@mail.example.org>" in lines
    assert "RECEIVED  3 hops, oldest first, times in UTC" in lines
    assert any("helo mail.example.org" in line and "ip 198.51.100.25" in line for line in lines)
    assert "AUTHENTICATION RESULTS  as recorded in the headers; not verified" in lines
    assert "DKIM SIGNATURES  not verified" in lines
    assert "ADDRESSES" in lines
    assert "ARTIFACTS  12; header of first occurrence" in lines
    assert max(len(line) for line in lines) <= 100
    # Section order: addresses before the Received hops.
    assert lines.index("ADDRESSES") < lines.index("RECEIVED  3 hops, oldest first, times in UTC")


def test_text_sample_mbox(capsys, monkeypatch):
    monkeypatch.chdir(FIXTURES)  # a relative path, as in test_text_gmail
    assert main(["sample.mbox"]) == EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    sections = [lines[i + 1] for i, line in enumerate(lines) if line == "=" * 100]
    assert sections == [f"sample.mbox#{n}" for n in range(1, 9)]
    first_line = (FIXTURES / "sample.mbox").read_bytes().split(b"\n", 1)[0].decode("ascii")
    assert lines[2] == f"  mbox        {first_line}   (separator at byte 0)"


def test_text_spoofed(capsys):
    assert main([str(FIXTURES / "spoofed.eml")]) == EXIT_OK
    out = capsys.readouterr().out
    assert "security@example.com" in out and "alerts@example.biz" in out
    assert "Reply-To" in out and "Return-Path" in out
    assert any(" dmarc " in line and " fail " in line for line in out.splitlines())


def test_jsonl_gmail(capsys):
    assert main(["-f", "jsonl", str(FIXTURES / "gmail.eml")]) == EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 1
    obj = json.loads(lines[0])
    assert obj["source"] == str(FIXTURES / "gmail.eml")
    assert [h["from_ip"] for h in obj["hops"]] == ["203.0.113.77", "198.51.100.25", None]
    assert obj["hops"][1]["timestamp"] == "2026-11-10T16:15:41+00:00"
    assert obj["hops"][1]["delay_s"] == 2.0
    assert obj["dkim"][0]["signed_at"] == "2025-11-10T16:15:40+00:00"
    assert {"type": "ip", "value": "192.0.2.10", "source_header": "Received",
            "ip_class": "documentation", "free_text": False,
            "query_params": None} in obj["artifacts"]
    assert obj["message_ids"] == ["<CAF1a2b3c4d5e6f@mail.example.org>"]
    assert obj["subjects"] == [{"raw": " Quarterly figures", "decoded": "Quarterly figures"}]
    assert (obj["mbox_from_line"], obj["mbox_offset"]) == (None, None)
    assert [h["tls"] for h in obj["hops"]] == [True, True, None]
    assert obj["headers_raw"][0] == ["Delivered-To", " alice@example.net"]


def test_jsonl_sample_mbox(capsys):
    assert main(["-f", "jsonl", str(FIXTURES / "sample.mbox")]) == EXIT_OK
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 8
    assert [json.loads(line)["source"] for line in lines] == [
        f"{FIXTURES / 'sample.mbox'}#{n}" for n in range(1, 9)
    ]


def test_output_file(tmp_path):
    out = tmp_path / "out.jsonl"
    assert main(["-f", "jsonl", "-o", str(out), str(FIXTURES / "sample.mbox")]) == EXIT_OK
    assert len(out.read_text(encoding="utf-8").splitlines()) == 8


def test_output_file_unwritable(tmp_path, capsys):
    out = tmp_path / "missing_dir" / "out.txt"
    assert main(["-o", str(out), str(FIXTURES / "gmail.eml")]) == EXIT_ERROR
    assert "missing_dir" in capsys.readouterr().err


def test_stdin(monkeypatch, capsys):
    import io

    data = (FIXTURES / "gmail.eml").read_bytes()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
    assert main(["-f", "jsonl", "-"]) == EXIT_OK
    assert json.loads(capsys.readouterr().out)["source"] == "-"


def test_empty_input_not_reported(tmp_path, capsys):
    empty = tmp_path / "empty.eml"
    empty.write_bytes(b"")
    rc = main(["-f", "jsonl", str(empty), str(FIXTURES / "gmail.eml")])
    assert rc == EXIT_ERROR
    captured = capsys.readouterr()
    assert f"mailhdr: {empty}: empty input (0 bytes)" in captured.err
    assert [json.loads(line)["source"] for line in captured.out.splitlines()] == [
        str(FIXTURES / "gmail.eml")
    ]


def test_mbox_separator_and_offset_recorded(capsys):
    path = FIXTURES / "sample.mbox"
    data = path.read_bytes()
    assert main(["-f", "jsonl", str(path)]) == EXIT_OK
    objs = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    for obj in objs:
        offset = obj["mbox_offset"]
        line = data[offset:].split(b"\n", 1)[0].decode("ascii", "surrogateescape")
        assert line == obj["mbox_from_line"] and line.startswith("From ")
    assert objs[0]["mbox_offset"] == 0


def _stdin(monkeypatch, data: bytes) -> None:
    import io

    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))


def _sources(out: str) -> list[str]:
    return [json.loads(line)["source"] for line in out.splitlines()]


class _Tty:
    def isatty(self) -> bool:
        return True


def test_no_file_reads_piped_stdin(monkeypatch, capsys):
    _stdin(monkeypatch, (FIXTURES / "gmail.eml").read_bytes())
    assert main(["-f", "jsonl"]) == EXIT_OK
    assert _sources(capsys.readouterr().out) == ["-"]


def test_no_file_with_terminal_stdin_is_usage_error(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", _Tty())
    try:
        main(["-f", "jsonl"])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("no input was accepted")
    assert "no input" in capsys.readouterr().err


def test_empty_stdin_not_reported(monkeypatch, capsys):
    _stdin(monkeypatch, b"")
    assert main(["-f", "jsonl"]) == EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "mailhdr: -: empty input (0 bytes)" in captured.err


def _write_list(tmp_path, names: list[str], sep: bytes, final: bool = True) -> str:
    path = tmp_path / "list"
    data = sep.join(os.fsencode(name) for name in names) + (sep if final else b"")
    path.write_bytes(data)
    return str(path)


EML = [str(p) for p in sorted(FIXTURES.glob("*.eml"))]


def test_files_from_lf(tmp_path, capsys):
    lst = _write_list(tmp_path, EML, b"\n")
    assert main(["-f", "jsonl", "--files-from", lst]) == EXIT_OK
    assert _sources(capsys.readouterr().out) == EML


def test_files_from_nul(tmp_path, capsys):
    lst = _write_list(tmp_path, EML, b"\0", final=False)
    assert main(["-f", "jsonl", "--files-from", lst, "-0"]) == EXIT_OK
    assert _sources(capsys.readouterr().out) == EML


def test_files_from_stdin_after_file_args(monkeypatch, capsys):
    _stdin(monkeypatch, ("\n".join(EML[1:3]) + "\n").encode())
    assert main(["-f", "jsonl", "--files-from", "-", EML[0]]) == EXIT_OK
    assert _sources(capsys.readouterr().out) == EML[:3]


def test_files_from_empty_entries_ignored(tmp_path, capsys):
    lst = tmp_path / "list"
    lst.write_bytes(f"\n{EML[0]}\n\n{EML[1]}\n\n".encode())
    assert main(["-f", "jsonl", "--files-from", str(lst)]) == EXIT_OK
    assert _sources(capsys.readouterr().out) == EML[:2]


def test_files_from_empty_list(tmp_path, capsys):
    lst = tmp_path / "list"
    lst.write_bytes(b"")
    assert main(["-f", "jsonl", "--files-from", str(lst)]) == EXIT_OK
    assert capsys.readouterr().out == ""


def test_files_from_keeps_cr_and_non_utf8_names(tmp_path, capsys):
    data = (FIXTURES / "gmail.eml").read_bytes()
    cr_name = tmp_path / "cr.eml\r"
    cr_name.write_bytes(data)
    raw_name = os.fsdecode(os.fsencode(str(tmp_path)) + b"/caf\xe9.eml")
    Path(raw_name).write_bytes(data)
    lst = tmp_path / "list"
    lst.write_bytes(os.fsencode(str(cr_name)) + b"\n" + os.fsencode(raw_name) + b"\n")
    assert main(["-f", "jsonl", "--files-from", str(lst)]) == EXIT_OK
    assert _sources(capsys.readouterr().out) == [str(cr_name), raw_name]


def test_files_from_dash_entry_is_a_file(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "-").write_bytes((FIXTURES / "gmail.eml").read_bytes())
    (tmp_path / "list").write_bytes(b"-\n")
    assert main(["-f", "jsonl", "--files-from", "list"]) == EXIT_OK
    assert _sources(capsys.readouterr().out) == [os.path.join(".", "-")]


def test_files_from_unreadable(tmp_path, capsys):
    missing = tmp_path / "missing"
    assert main(["-f", "jsonl", "--files-from", str(missing), EML[0]]) == EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"mailhdr: {missing}: No such file or directory" in captured.err


def test_null_without_files_from_is_usage_error(capsys):
    try:
        main(["-0", EML[0]])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("-0 without --files-from was accepted")
    assert "requires --files-from" in capsys.readouterr().err


def test_files_from_stdin_and_stdin_file(capsys):
    assert main(["--files-from", "-", "-"]) == EXIT_ERROR
    assert "stdin cannot be both" in capsys.readouterr().err


def test_files_from_output_file_holds_every_record(tmp_path):
    lst = _write_list(tmp_path, [*EML, str(FIXTURES / "sample.mbox")], b"\n")
    out = tmp_path / "out.jsonl"
    assert main(["-f", "jsonl", "--files-from", lst, "-o", str(out)]) == EXIT_OK
    assert len(out.read_text(encoding="utf-8").splitlines()) == len(EML) + 8


def _tree(tmp_path):
    data = (FIXTURES / "gmail.eml").read_bytes()
    top = tmp_path / "top"
    (top / "sub").mkdir(parents=True)
    for rel in ("b.eml", ".hidden.eml", "a.eml", "sub/c.eml"):
        (top / rel).write_bytes(data)
    (top / "link.eml").symlink_to(top / "a.eml")
    (top / "linkdir").symlink_to(top / "sub")
    return top


def test_recursive_walk(tmp_path, capsys):
    top = _tree(tmp_path)
    assert main(["-f", "jsonl", "-r", str(top)]) == EXIT_OK
    captured = capsys.readouterr()
    assert _sources(captured.out) == [
        str(top / rel) for rel in (".hidden.eml", "a.eml", "b.eml", "sub/c.eml")
    ]
    assert f"mailhdr: {top / 'link.eml'}: skipped (not a regular file)" in captured.err
    assert f"mailhdr: {top / 'linkdir'}: skipped (not a regular file)" in captured.err


def test_directory_without_recursive(tmp_path, capsys):
    top = _tree(tmp_path)
    assert main(["-f", "jsonl", str(top), EML[0]]) == EXIT_ERROR
    captured = capsys.readouterr()
    assert f"mailhdr: {top}: Is a directory (use -r)" in captured.err
    assert _sources(captured.out) == [EML[0]]


def test_glob_expands_sorted(capsys):
    assert main(["-f", "jsonl", "-g", str(FIXTURES / "*.eml")]) == EXIT_OK
    assert _sources(capsys.readouterr().out) == EML


def test_glob_no_match(tmp_path, capsys):
    pattern = str(tmp_path / "*.eml")
    assert main(["-f", "jsonl", "-g", pattern, EML[0]]) == EXIT_ERROR
    captured = capsys.readouterr()
    assert f"mailhdr: {pattern}: no files match" in captured.err
    assert _sources(captured.out) == [EML[0]]


def test_pattern_literal_without_glob(tmp_path, capsys):
    (tmp_path / "msg1.eml").write_bytes((FIXTURES / "gmail.eml").read_bytes())
    name = str(tmp_path / "msg[1].eml")
    assert main(["-f", "jsonl", name]) == EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"mailhdr: {name}: No such file or directory" in captured.err


def test_files_from_entries_not_globbed(tmp_path, capsys):
    (tmp_path / "msg1.eml").write_bytes((FIXTURES / "gmail.eml").read_bytes())
    name = str(tmp_path / "msg[1].eml")
    lst = _write_list(tmp_path, [name], b"\n")
    assert main(["-f", "jsonl", "-g", "--files-from", lst]) == EXIT_ERROR
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"mailhdr: {name}: No such file or directory" in captured.err
