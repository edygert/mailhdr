import json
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
