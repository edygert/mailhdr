# Importing mailhdr JSON Lines output into DuckDB

This document lists the steps to load `mailhdr -f jsonl` output into a new DuckDB database file
and query it with SQL. The steps were tested with DuckDB 2.0.1 (CLI and Python package) and
mailhdr 0.5.0.

## 1. Generate the JSON Lines file

```sh
mailhdr -f jsonl -o messages.jsonl /path/to/mail/*.eml
mailhdr -f jsonl -o messages.jsonl mailbox.mbox
```

Each line of `messages.jsonl` is 1 message. The `source` value of each line is the input path as
given on the command line, so run `mailhdr` from the directory whose relative paths you want
stored (for example `cd /path/to/mail && mailhdr -f jsonl -o ../messages.jsonl *.eml`). For an
mbox, `source` is `PATH#N`, where N is the message number counted from 1.

Keep `messages.jsonl` after the import: it is the unmodified `mailhdr` output, and step 3 refers
to it.

## 2. Create the database

```sh
duckdb messages.duckdb
```

```sql
CREATE TABLE msgs AS
SELECT *
FROM read_json_auto('messages.jsonl',
                    format = 'newline_delimited',
                    sample_size = -1);
```

- `format = 'newline_delimited'`: 1 JSON object per line.
- `sample_size = -1`: DuckDB infers each column's type from every record. By default it reads
  only the first 20,480 records, and a value in a later record that does not fit the inferred
  type fails the import.

The result is 1 row per message. If the statement succeeds, go to step 4. If it fails with
`Malformed JSON ... invalid high surrogate in string`, do step 3.

## 3. Convert lone surrogate escapes (only when step 2 fails)

`mailhdr` decodes each raw header byte 0x80..0xFF as the lone surrogate U+DC80..U+DCFF and
writes it in JSON as the escape `\udc80`..`\udcff` (see "JSON Lines" in `README.md`). DuckDB
rejects a lone surrogate escape as malformed JSON and imports none of the file. A surrogate pair
(for example `👩`, the JSON escape of U+1F469) is valid JSON and is accepted. A file
whose raw headers are all 7-bit ASCII contains no lone surrogate escape.

Do not use `ignore_errors = true` for this: it drops every message whose line contains a lone
surrogate escape, and the database then holds fewer rows than the JSON Lines file.

The script below writes a copy of the file in which each lone surrogate U+DC80..U+DCFF is
replaced by its 6-character escape text, for example the text `\udce9` for raw byte 0xE9. Every
other value is unchanged. It adds the key `jsonl_surrogates_rewritten` to each record: `true`
when the record contained at least 1 lone surrogate, `false` otherwise. It prints the number of
records rewritten. Save it as `rewrite_surrogates.py` in a directory other than the one that
holds the mail:

```python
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
```

```sh
python3 -I rewrite_surrogates.py messages.jsonl messages.duckdb-input.jsonl
```

Then run step 2 with `messages.duckdb-input.jsonl` in place of `messages.jsonl`.

Constraint: in the database, the 6-character text `\udcXX` has 2 possible origins: raw byte
0xXX, or header text that literally contained the characters `\udcXX`. The 2 cases are
distinguishable only in the original `messages.jsonl`, where a raw byte is the escape `\udcXX`
and literal text is `\\udcXX`. The `jsonl_surrogates_rewritten` column limits the check to the
rows that are `true`.

## 4. Check the import

```sql
SELECT count(*) FROM msgs;   -- equals the line count of the JSON Lines file (wc -l)
DESCRIBE msgs;
```

## The `msgs` table

The table has 1 row per message, and 1 column per top-level key of the JSON Lines record.
`source` is a single value; every other column except `mbox_from_line` and `mbox_offset` is a
list. The meaning of every field is in "JSON Lines" in `README.md`.

| Column | DuckDB type | 1 list item is |
|---|---|---|
| `source` | `VARCHAR` | (not a list) the input path |
| `message_ids` | `VARCHAR[]` | 1 `Message-ID` value |
| `subjects` | `STRUCT(raw, decoded)[]` | 1 `Subject` header |
| `mbox_from_line`, `mbox_offset` | `VARCHAR`, `BIGINT`; `NULL` when every input is a single message | (not a list) the mbox separator line and its byte offset |
| `hops` | `STRUCT(...)[]` | 1 `Received` header, oldest first |
| `auth` | `STRUCT(...)[]`; `JSON[]` when no message has a result | 1 recorded authentication result |
| `dkim` | `STRUCT(...)[]` | 1 `DKIM-Signature` header |
| `addresses` | `STRUCT(...)[]` | 1 mailbox in an address header |
| `artifacts` | `STRUCT(...)[]` | 1 extracted `(type, value)` pair |
| `headers_raw` | `VARCHAR[][]` | 1 header as `[name, raw value]` |
| `jsonl_surrogates_rewritten` | `BOOLEAN` | (not a list) present only when step 3 was used |

DuckDB infers each type from the values present in the file, so 2 types depend on the input:

- A list that is empty in every record (for example `auth` when no message has an
  `Authentication-Results`, `ARC-*`, or `Received-SPF` header) has the type `JSON[]`, because no
  item exists to infer a `STRUCT` from.
- A field that is `null` in every record has the type `NULL` (for example `mbox_from_line` and
  `mbox_offset` when every input is a single message, or `auth[].method_version` when no result
  states a version).

When the input has authentication results, `auth` is a `STRUCT` list whose `properties` and
`duplicate_properties` are `MAP(VARCHAR, VARCHAR)` and `MAP(VARCHAR, JSON)`; a property is read
with `r.properties['header.d']`.

## Timestamps

`hops[].timestamp`, `dkim[].signed_at`, and `dkim[].expires_at` are ISO 8601 strings in the
JSON Lines file. A timestamp whose date states an offset or a known zone name is written in UTC
with `+00:00`; any other timestamp is the wall-clock time as written, with no offset (see the
`received_date_*` parse error codes in `README.md`).

DuckDB's type for each of these fields depends on the strings in the file:

- Every non-null value ends in `+00:00`: the type is `TIMESTAMP WITH TIME ZONE`. DuckDB stores
  the instant and displays it in the session time zone (`SELECT current_setting('TimeZone')`),
  so `2023-01-05T18:48:03+00:00` is shown as `2023-01-05 13:48:03-05` when the session zone is
  `America/New_York`. Run `SET TimeZone = 'UTC';` to display UTC.
- The field mixes values with `+00:00` and values with no offset: the type is `VARCHAR`, and each
  value is the string as `mailhdr` wrote it. DuckDB assigns no offset to the values that have
  none. Cast only the values that end in `+00:00`, for example
  `CASE WHEN h.timestamp LIKE '%+00:00' THEN h.timestamp::TIMESTAMPTZ END`.
- Every non-null value has no offset: the type is `TIMESTAMP` (without time zone), the
  wall-clock time as written.

The offset that the header itself states is kept only in `hops[].timestamp_raw`.

## Querying list columns

`unnest` turns each item of a list into its own row; `t(a)` names the item, and `a.field` reads
a `STRUCT` field:

```sql
-- every address, 1 row per (message, address)
SELECT m.source, a.header, a.display_name, a.address
FROM msgs m, unnest(m.addresses) t(a);

-- From domains by message count (domains compare case-insensitively)
SELECT lower(a.domain) AS from_domain, count(*) AS messages
FROM msgs, unnest(addresses) t(a)
WHERE a.header = 'From'
GROUP BY 1 ORDER BY 2 DESC;

-- every Received hop
SELECT m.source, h.index, h.from_ip, h.from_rdns, h.by_host, h.timestamp, h.timestamp_raw
FROM msgs m, unnest(m.hops) t(h)
ORDER BY m.source, h.index;

-- global IP artifacts by message count
SELECT a.value, count(*) AS messages
FROM msgs, unnest(artifacts) t(a)
WHERE a.type = 'ip' AND a.ip_class = 'global'
GROUP BY 1 ORDER BY 2 DESC;

-- recorded authentication results
SELECT m.source, r.source_header, r.method, r.result, r.recorded_by
FROM msgs m, unnest(m.auth) t(r);
```

Without `unnest`, a list is read with list functions: `len(hops)` is the item count,
`subjects[1].decoded` is the first item (lists are indexed from 1), and
`list_transform(addresses, x -> x.address)` is the list of addresses of 1 message.

Header names in `addresses[].header` and `headers_raw` are stored as written in the message
(`From`, `To`, `CC`); compare with `lower(a.header) = 'cc'` to match every spelling.

## Database file lock

A DuckDB process that opens a database file for writing holds a lock on it, and a second process
cannot open the file, even with `duckdb -readonly`, until the first process exits. Close the
interactive `duckdb` session before running a query from a script, or open the file read-only in
every process that only queries it.
