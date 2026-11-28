"""Command-line entry point (``mailhdr``).

Output formats: ``text`` (terminal report, the default) and ``jsonl`` (1 JSON object per
message, 1 object per line).

Exit codes: 0 = every input was read, 2 = input, usage, or output error (argparse also exits with
2 on usage errors). An input that cannot be read is reported on stderr and the remaining inputs
are still processed; the exit code is then 2.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import TextIO

from mailhdr import __version__
from mailhdr.analyze import analyze
from mailhdr.loader import LoaderError, MboxSplit, iter_parsed_sources
from mailhdr.model import Report
from mailhdr.output.json_out import write_jsonl
from mailhdr.output.text import write_text

EXIT_OK = 0
EXIT_ERROR = 2

WRITERS: dict[str, Callable[[Iterable[Report], TextIO], None]] = {
    "text": write_text,
    "jsonl": write_jsonl,
}
FORMATS = tuple(WRITERS)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mailhdr",
        description=(
            "Offline email header analyzer for .eml, raw header text, and mbox files. "
            "Performs no DNS, HTTP, or socket traffic. Authentication results are reported "
            "as recorded in the headers and are not verified."
        ),
    )
    p.add_argument("files", nargs="+", metavar="FILE", help="input file, or - for stdin")
    p.add_argument(
        "-f",
        "--format",
        choices=FORMATS,
        default="text",
        help="text: terminal report; jsonl: 1 JSON object per message per line (default text)",
    )
    p.add_argument("-o", "--output", metavar="OUT", help="write output to OUT instead of stdout")
    p.add_argument(
        "--mbox-split",
        choices=[m.value for m in MboxSplit],
        default=MboxSplit.STRICT.value,
        help=(
            "strict: a 'From ' line separates messages only after an empty line and before a "
            "header line; stdlib: split as Python's mailbox.mbox does (default strict)"
        ),
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


class _Run:
    """Yields 1 ``Report`` per input message and records unreadable inputs in ``status``."""

    def __init__(self, files: Sequence[str], mbox_split: str) -> None:
        self.files = files
        self.mbox_split = mbox_split
        self.status = EXIT_OK

    def reports(self) -> Iterator[Report]:
        for path in self.files:
            try:
                for source, parsed in iter_parsed_sources(path, self.mbox_split):
                    yield analyze(
                        source.source_id, parsed, source.mbox_from_line, source.mbox_offset
                    )
            except LoaderError as exc:
                print(f"mailhdr: {exc}", file=sys.stderr)
                self.status = EXIT_ERROR


def main(argv: Sequence[str] | None = None) -> int:
    logging.getLogger("mailparser").setLevel(logging.ERROR)
    args = build_parser().parse_args(argv)
    if args.files.count("-") > 1:
        print("mailhdr: stdin (-) may be given only once", file=sys.stderr)
        return EXIT_ERROR

    out: TextIO = sys.stdout
    try:
        if args.output:
            out = open(args.output, "w", encoding="utf-8", newline="")
        run = _Run(args.files, args.mbox_split)
        WRITERS[args.format](run.reports(), out)
        out.flush()
        return run.status
    except BrokenPipeError:
        # The reader of stdout exited (for example `mailhdr x.mbox | head`). Point stdout at
        # /dev/null so that the interpreter's flush at exit does not raise again.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return EXIT_ERROR
    except OSError as exc:
        print(f"mailhdr: {args.output or '<stdout>'}: {exc.strerror or exc}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        if out is not sys.stdout:
            out.close()


if __name__ == "__main__":
    sys.exit(main())
