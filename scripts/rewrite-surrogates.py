#!/usr/bin/env python3
# Copy a mailhdr JSON Lines file, replacing each raw-byte escape so that DuckDB can import it.
#
# Usage: rewrite-surrogates.py INPUT.jsonl OUTPUT.jsonl
#
# mailhdr writes each header byte 0x80..0xFF as a lone surrogate escape, \udc80..\udcff.
# DuckDB rejects a lone surrogate as malformed JSON. This script writes each one as the same
# 6 characters of plain text: raw byte 0xE9 becomes the text \udce9. Every other value is
# unchanged. Each output record gets the field jsonl_surrogates_rewritten: true if the record
# had at least 1 replacement, false otherwise. The number of rewritten records is printed to
# stderr.
#
# After the rewrite, the text \udce9 is either raw byte 0xE9 or header text that contained those
# characters as written. Only INPUT.jsonl tells the 2 apart: a raw byte is written there as
# \udce9, and the literal text as \\udce9. Keep INPUT.jsonl.
#
# Requires: Python 3 (standard library only). See docs/duckdb.md.

import json
import re
import sys

LONE = re.compile(r"[\udc80-\udcff]")


def fix(value):
    if isinstance(value, str):
        return LONE.sub(lambda m: "\\u%04x" % ord(m.group()), value)
    if isinstance(value, list):
        return [fix(item) for item in value]
    if isinstance(value, dict):
        return {fix(key): fix(item) for key, item in value.items()}
    return value


def main():
    if len(sys.argv) != 3:
        print("usage: rewrite-surrogates.py INPUT.jsonl OUTPUT.jsonl", file=sys.stderr)
        return 2
    rewritten = 0
    with open(sys.argv[1], encoding="utf-8") as src, \
            open(sys.argv[2], "w", encoding="utf-8") as dst:
        for line in src:
            record = json.loads(line)
            fixed = fix(record)
            changed = fixed != record
            rewritten += changed
            fixed["jsonl_surrogates_rewritten"] = changed
            dst.write(json.dumps(fixed, ensure_ascii=True) + "\n")
    print(f"{rewritten} records rewritten", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
