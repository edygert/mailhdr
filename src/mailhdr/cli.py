"""Command-line entry point (``mailhdr``).

Output formats: ``text`` (terminal report, the default) and ``jsonl`` (1 JSON object per
message, 1 object per line).

Inputs, in this order:

1. Each FILE argument. ``-`` is stdin. With ``-g`` an argument that contains ``*``, ``?``, or
   ``[`` is a pattern, expanded with ``glob.glob`` and sorted by code point.
2. Each path in ``--files-from LIST``, separated by LF, or by NUL with ``-0``. These paths are
   never expanded, and an entry ``-`` is the file ``./-``, not stdin.

With no FILE and no ``--files-from``, stdin is read when it is not a terminal. A directory is
an error unless ``-r`` is given; ``-r`` walks it (see ``_Run._walk``).

Exit codes: 0 = every input was read, 2 = input, usage, or output error (argparse also exits with
2 on usage errors). An input that cannot be read, a 0-byte input, a pattern with no match, and a
directory without ``-r`` are reported on stderr and the remaining inputs are still processed; the
exit code is then 2.
"""

from __future__ import annotations

import argparse
import glob
import logging
import os
import sys
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path
from typing import TextIO

from mailhdr import __version__
from mailhdr.api import iter_reports
from mailhdr.loader import STDIN, LoaderError, MboxSplit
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

GLOB_CHARS = frozenset("*?[")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mailhdr",
        description=(
            "Offline email header analyzer for .eml, raw header text, and mbox files. "
            "Performs no DNS, HTTP, or socket traffic. Authentication results are reported "
            "as recorded in the headers and are not verified."
        ),
    )
    p.add_argument(
        "files",
        nargs="*",
        metavar="FILE",
        help="input file, or - for stdin (default: stdin, when it is not a terminal)",
    )
    p.add_argument(
        "-f",
        "--format",
        choices=FORMATS,
        default="text",
        help="text: terminal report; jsonl: 1 JSON object per message per line (default text)",
    )
    p.add_argument("-o", "--output", metavar="OUT", help="write output to OUT instead of stdout")
    p.add_argument(
        "--files-from",
        metavar="LIST",
        help="read input paths from LIST (- for stdin), 1 per line; processed after FILE",
    )
    p.add_argument(
        "-0",
        "--null",
        action="store_true",
        help="paths in LIST are separated by NUL bytes, as written by find -print0",
    )
    p.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="process every regular file in a directory and its subdirectories",
    )
    p.add_argument(
        "-g",
        "--glob",
        action="store_true",
        help="expand a FILE argument that contains * ? or [ as a pattern (not LIST paths)",
    )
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


def read_list(name: str, separator: bytes) -> list[str]:
    """The paths in the list file ``name`` (``-`` is stdin).

    Only ``separator`` is removed: a CR stays part of a name. Empty entries, including the one
    after a final separator, are ignored. Each entry is decoded with ``os.fsdecode``, so a name
    that is not valid UTF-8 still names its file. Raises ``OSError`` when ``name`` cannot be read.
    """
    data = sys.stdin.buffer.read() if name == STDIN else Path(name).read_bytes()
    return [os.fsdecode(entry) for entry in data.split(separator) if entry]


class _Run:
    """Expands the inputs to paths, yields 1 ``Report`` per message, and records errors in
    ``status``."""

    def __init__(
        self,
        files: Sequence[str],
        listed: Sequence[str],
        mbox_split: str,
        recursive: bool,
        expand_globs: bool,
    ) -> None:
        self.files = files
        self.listed = listed
        self.mbox_split = mbox_split
        self.recursive = recursive
        self.expand_globs = expand_globs
        self.status = EXIT_OK

    def _error(self, message: str) -> None:
        print(f"mailhdr: {message}", file=sys.stderr)
        self.status = EXIT_ERROR

    def paths(self) -> Iterator[str]:
        for arg in self.files:
            if arg == STDIN:
                yield arg
            elif self.expand_globs and GLOB_CHARS.intersection(arg):
                matches = sorted(glob.glob(arg))
                if not matches:
                    self._error(f"{arg}: no files match")
                for match in matches:
                    yield from self._expand_dir(match)
            else:
                yield from self._expand_dir(arg)
        for entry in self.listed:
            yield from self._expand_dir(os.path.join(os.curdir, entry) if entry == STDIN else entry)

    def _expand_dir(self, path: str) -> Iterator[str]:
        if not os.path.isdir(path):
            yield path
        elif self.recursive:
            yield from self._walk(path)
        else:
            self._error(f"{path}: Is a directory (use -r)")

    def _walk(self, top: str) -> Iterator[str]:
        """Yield every regular file under ``top``: the files of a directory, then its
        subdirectories, each in code-point order. Hidden names are included. A symbolic link or
        special file found in the walk is reported on stderr as skipped; it does not change the
        exit code. A directory that cannot be read is an error."""

        def onerror(exc: OSError) -> None:
            self._error(f"{exc.filename}: {exc.strerror or exc}")

        for dirpath, dirnames, filenames in os.walk(top, onerror=onerror):
            links = [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]
            dirnames[:] = sorted(d for d in dirnames if d not in links)
            for name in sorted(filenames + links):
                path = os.path.join(dirpath, name)
                if os.path.isfile(path) and not os.path.islink(path):
                    yield path
                else:
                    print(f"mailhdr: {path}: skipped (not a regular file)", file=sys.stderr)

    def reports(self) -> Iterator[Report]:
        for path in self.paths():
            try:
                yield from iter_reports(path, self.mbox_split)
            except LoaderError as exc:
                self._error(str(exc))


def main(argv: Sequence[str] | None = None) -> int:
    logging.getLogger("mailparser").setLevel(logging.ERROR)
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.null and args.files_from is None:
        parser.error("-0/--null requires --files-from")
    files: list[str] = args.files
    if not files and args.files_from is None:
        if sys.stdin is None or sys.stdin.isatty():
            parser.error("no input: give FILE, --files-from LIST, or pipe a message to stdin")
        files = [STDIN]
    if files.count(STDIN) > 1:
        print("mailhdr: stdin (-) may be given only once", file=sys.stderr)
        return EXIT_ERROR
    if args.files_from == STDIN and STDIN in files:
        print("mailhdr: stdin cannot be both --files-from - and a FILE (-)", file=sys.stderr)
        return EXIT_ERROR

    listed: list[str] = []
    if args.files_from is not None:
        try:
            listed = read_list(args.files_from, b"\0" if args.null else b"\n")
        except OSError as exc:
            print(f"mailhdr: {args.files_from}: {exc.strerror or exc}", file=sys.stderr)
            return EXIT_ERROR

    out: TextIO = sys.stdout
    try:
        if args.output:
            out = open(args.output, "w", encoding="utf-8", newline="")
        run = _Run(files, listed, args.mbox_split, args.recursive, args.glob)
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
