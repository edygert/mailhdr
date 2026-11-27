"""Command-line entry point (``mailhdr``).

Exit codes: 0 = no high-severity findings, 1 = at least one high-severity finding,
2 = input or usage error (argparse also exits with 2 on usage errors).
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence

from mailhdr import __version__
from mailhdr.loader import LoaderError, MboxSplit, iter_parsed

EXIT_OK = 0
EXIT_HIGH = 1
EXIT_ERROR = 2

FORMATS = ("text", "json", "jsonl", "csv")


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
    p.add_argument("-f", "--format", choices=FORMATS, default="text", help="output format")
    p.add_argument("-o", "--output", metavar="OUT", help="write output to OUT instead of stdout")
    p.add_argument("--csv-iocs", metavar="PATH", help="also write an IOC CSV to PATH")
    p.add_argument(
        "--max-hop-delay",
        type=float,
        default=3600.0,
        metavar="S",
        help="hop delay in seconds above which hop_delay_exceeded is reported (default 3600)",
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


def main(argv: Sequence[str] | None = None) -> int:
    logging.getLogger("mailparser").setLevel(logging.ERROR)
    args = build_parser().parse_args(argv)
    if args.files.count("-") > 1:
        print("mailhdr: stdin (-) may be given only once", file=sys.stderr)
        return EXIT_ERROR

    out = sys.stdout
    status = EXIT_OK
    try:
        if args.output:
            out = open(args.output, "w", encoding="utf-8", newline="")
        for path in args.files:
            try:
                for source_id, _raw, parsed in iter_parsed(path, args.mbox_split):
                    # Phase 1 skeleton: analysis and formatters are added in later phases.
                    print(f"{source_id}\t{parsed.message_id or ''}", file=out)
            except LoaderError as exc:
                print(f"mailhdr: {exc}", file=sys.stderr)
                status = EXIT_ERROR
    except OSError as exc:
        print(f"mailhdr: {args.output}: {exc.strerror or exc}", file=sys.stderr)
        return EXIT_ERROR
    finally:
        if out is not sys.stdout:
            out.close()
    return status


if __name__ == "__main__":
    sys.exit(main())
