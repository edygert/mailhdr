# Importing mailhdr JSON Lines output into DuckDB

These steps load `mailhdr -f jsonl` output into a DuckDB database file, 1 table row per message.
They were tested with DuckDB 2.0.1 and mailhdr 0.5.0.

## 1. Write the JSON Lines file

```sh
cd /path/to/mail
mailhdr -f jsonl -o ../messages.jsonl *.eml
```

`mailhdr` writes 1 line per message. The `source` field of each line is the path as given on the
command line; with the commands above, it is the file name (`message1.eml`). For an mbox input,
`source` is `PATH#N`, where N is the message number counted from 1.

Keep `messages.jsonl`. Step 3, when it is needed, writes a modified copy, and only the original
file shows which characters were raw bytes.

## 2. Create the table

Open a new database file:

```sh
duckdb messages.duckdb
```

Create the table `msgs` from the JSON Lines file:

```sql
CREATE TABLE msgs AS
SELECT *
FROM read_json_auto('messages.jsonl',
                    format = 'newline_delimited',
                    sample_size = -1);
```

- `format = 'newline_delimited'`: each line is 1 JSON object.
- `sample_size = -1`: DuckDB chooses each column's type after reading every record. The default
  is the first 20,480 records; with the default, a later value that does not fit the chosen type
  stops the import with an error.

If the statement fails with `Malformed JSON ... invalid high surrogate in string`, do step 3.
Otherwise go to step 4.

## 3. Rewrite raw-byte escapes (only if step 2 fails)

`mailhdr` writes each header byte 0x80..0xFF as a JSON escape in the range `\udc80`..`\udcff`
(see "JSON Lines" in `README.md`). These escapes are lone surrogates, which DuckDB rejects as
malformed JSON; 1 such escape anywhere in the file stops the whole import. A file whose headers
contain only 7-bit ASCII bytes has none of these escapes.

Do not set `ignore_errors = true` to get past the error. It skips every line that contains one of
these escapes, so the table silently holds fewer messages than the file.

`scripts/rewrite-surrogates.py` copies the file and replaces each raw-byte escape with the same
6 characters as plain text: raw byte 0xE9 becomes the text `\udce9`. It adds the field
`jsonl_surrogates_rewritten` to each record, `true` if the record had at least 1 replacement.
It needs only Python 3.

```sh
python3 -I scripts/rewrite-surrogates.py messages.jsonl messages-rewritten.jsonl
```

Then repeat step 2 with `messages-rewritten.jsonl` in place of `messages.jsonl`.

Constraint: after the rewrite, the text `\udce9` in the table is either raw byte 0xE9 or a header
that contained the characters `\udce9` as written. `messages.jsonl` tells the 2 apart: a raw byte
is written there as `\udce9`, and the literal text as `\\udce9`. Only rows with
`jsonl_surrogates_rewritten = true` can contain a raw byte.

## 4. Check the row count

```sql
SELECT count(*) FROM msgs;
```

The count equals the number of lines in the JSON Lines file (`wc -l messages.jsonl`).

## The `msgs` table

Each JSON Lines field is 1 column. `README.md` ("JSON Lines") defines every field.

| Column | DuckDB type | Holds |
|---|---|---|
| `source` | `VARCHAR` | the input path |
| `message_ids` | `VARCHAR[]` | 1 item per `Message-ID` header |
| `subjects` | `STRUCT(raw, decoded)[]` | 1 item per `Subject` header |
| `mbox_from_line` | `VARCHAR` | the mbox separator line |
| `mbox_offset` | `BIGINT` | the byte offset of that line in the mbox |
| `hops` | `STRUCT(...)[]` | 1 item per `Received` header, oldest first |
| `auth` | `STRUCT(...)[]` | 1 item per recorded authentication result |
| `dkim` | `STRUCT(...)[]` | 1 item per `DKIM-Signature` header |
| `addresses` | `STRUCT(...)[]` | 1 item per mailbox in an address header |
| `artifacts` | `STRUCT(...)[]` | 1 item per extracted `(type, value)` pair |
| `headers_raw` | `VARCHAR[][]` | 1 item per header: `[name, raw value]` |
| `jsonl_surrogates_rewritten` | `BOOLEAN` | exists only if step 3 was used |

DuckDB chooses each type from the values in the file, so 2 cases give other types:

- A field that is `null` in every record gets the type `NULL`. Examples: `mbox_from_line` and
  `mbox_offset` when no input is an mbox; `auth[].method_version` when no result states a
  version.
- A list that is empty in every record gets the type `JSON[]`. Example: `auth` when no message
  has an `Authentication-Results`, `ARC-*`, or `Received-SPF` header.

`auth[].properties` is a `MAP(VARCHAR, VARCHAR)`; read 1 property with
`r.properties['header.d']`.

## Timestamps

In the JSON Lines file, `hops[].timestamp`, `dkim[].signed_at`, and `dkim[].expires_at` are
strings. `mailhdr` converts a timestamp to UTC (`+00:00` suffix) when its date states an offset or
a known zone name. Otherwise it writes the time as written, with no offset; `README.md` lists the
`received_date_*` parse errors that mark these.

The DuckDB type of each field depends on which kinds of strings the file holds:

| Non-null values in the field | DuckDB type |
|---|---|
| all end in `+00:00` | `TIMESTAMP WITH TIME ZONE` |
| all have no offset | `TIMESTAMP` |
| both kinds | `VARCHAR` |

- `TIMESTAMP WITH TIME ZONE` values are displayed in the session time zone. In a session set to
  `America/New_York`, `2023-01-05T18:48:03+00:00` is displayed as `2023-01-05 13:48:03-05`. Run
  `SET TimeZone = 'UTC';` to display UTC.
- In a `VARCHAR` field, DuckDB assigns no offset to the values without one. To compare times,
  convert only the values that have one:
  `CASE WHEN h.timestamp LIKE '%+00:00' THEN h.timestamp::TIMESTAMPTZ END`.

`hops[].timestamp_raw` holds the date as the header wrote it, including its original offset.

## Querying list columns

`unnest` produces 1 row per list item. In `unnest(m.addresses) t(a)`, `a` is the item, and
`a.address` is one of its fields.

```sql
-- every address: 1 row per (message, address)
SELECT m.source, a.header, a.display_name, a.address
FROM msgs m, unnest(m.addresses) t(a);

-- message count per From domain (domain names are case-insensitive)
SELECT lower(a.domain) AS from_domain, count(*) AS messages
FROM msgs, unnest(addresses) t(a)
WHERE a.header = 'From'
GROUP BY 1 ORDER BY 2 DESC;

-- every Received hop, in order
SELECT m.source, h.index, h.from_ip, h.from_rdns, h.by_host, h.timestamp, h.timestamp_raw
FROM msgs m, unnest(m.hops) t(h)
ORDER BY m.source, h.index;

-- message count per global IP address
SELECT a.value, count(*) AS messages
FROM msgs, unnest(artifacts) t(a)
WHERE a.type = 'ip' AND a.ip_class = 'global'
GROUP BY 1 ORDER BY 2 DESC;

-- recorded authentication results
SELECT m.source, r.source_header, r.method, r.result, r.recorded_by
FROM msgs m, unnest(m.auth) t(r);
```

List functions read a list without `unnest`:

- `len(hops)`: the number of items.
- `subjects[1].decoded`: a field of the first item. Lists are indexed from 1.
- `list_transform(addresses, x -> x.address)`: 1 field from every item, as a list.

`addresses[].header` and the names in `headers_raw` keep the letter case of the message (`CC`
in one message, `Cc` in another). `lower(a.header) = 'cc'` matches both.

## Database file lock

While 1 process has a database file open for writing, no other process can open it, not even
with `duckdb -readonly`. Exit the interactive `duckdb` session before querying the file from
another process. Any number of processes can open the file at once if all of them use
`-readonly`.
