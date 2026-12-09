# mailhdr

`mailhdr` is an email header parser for forensic review of `.eml` and mbox files, usable as a
command-line tool and as a Python library. For each message it outputs:

- the Received-header hops, oldest first,
- the SPF, DKIM, DMARC, and ARC results recorded in the headers,
- the parsed DKIM-Signature tags,
- the parsed address headers,
- the artifacts found in the headers: IP addresses, email addresses, hostnames, URLs, and mailer
  strings. `mailhdr` makes no judgment about them.

The command writes a terminal text report or JSON Lines; the library returns `Report`
dataclasses (see [Library use](#library-use)). Version: 0.6.0.

## Scope

- **Offline only.** `mailhdr` opens no DNS, HTTP, or socket connection and performs no
  enrichment (reverse DNS, WHOIS, geolocation, or reputation lookups). The test suite passes
  under `unshare -rn`, in a network namespace that contains only a loopback interface in the
  down state.
- **Recorded authentication results are not verified.** Each SPF, DKIM, DMARC, and ARC result is
  the value that a host wrote into an `Authentication-Results`, `ARC-Authentication-Results`,
  `ARC-Seal`, or `Received-SPF` header. Each result carries `recorded_by`, the host that the
  header names as the recorder, and `verified = false`. DKIM signatures are parsed and not
  checked. Any of these headers can be written by the sender or by any hop.
- **No anomaly detection.** `mailhdr` parses the headers and saves the data fields. It applies
  no anomaly rules, severities, scores, or hop-trust judgments. A separate program reads the
  JSON Lines output, or the `Report` objects that the library returns, to determine anomalies.
- **RFC interpretation only.** A field value is given the meaning that the RFCs define for it
  (RFC 5321, RFC 5322, RFC 6532, RFC 8601, RFC 8617, RFC 7208, RFC 6376). Where a value has no
  clear meaning, `mailhdr` records no interpreted value. Examples: a date whose zone is neither
  a `+hhmm` offset nor a known zone name keeps its wall-clock time with no offset; an
  `Authentication-Results` value with no authserv-id in the RFC 8601 position gets
  `recorded_by = null`.
- **Invalid syntax.** A value that is not valid RFC syntax is still recorded when its parts are
  unambiguous, and it is flagged: `lenient = true` on addresses and authentication results, a
  `parse_errors` code on hops. The raw value is always kept (`raw`, `timestamp_raw`,
  `headers_raw`).
- **Inputs:** a single message (`.eml` or raw header text), an mbox file, or stdin (`-`). The
  library also accepts the same content as in-memory `bytes`. An input whose first line is a
  `From ` separator is read as an mbox; any other input is read as 1 message. Messages carved
  from packet captures, or stored as Outlook `.msg` files, must be converted to `.eml` by
  another tool first.

## Install

Requires Python 3.12 or later, and [uv](https://docs.astral.sh/uv/) or pip.

To install the `mailhdr` command from GitHub without cloning the repository:

```sh
uv tool install git+https://github.com/edygert/mailhdr
mailhdr --help
```

To install a specific release tag or commit, append `@<ref>` to the URL, for example
`git+https://github.com/edygert/mailhdr@v0.6.0`.

To update an installation made from the GitHub URL without a ref to the latest commit on
`master`:

```sh
uv tool upgrade mailhdr
```

An installation pinned to a ref stays at that ref under `uv tool upgrade`. To move it to a
different ref, reinstall with that ref:

```sh
uv tool install --force git+https://github.com/edygert/mailhdr@<ref>
```

To install from a local checkout instead:

```sh
uv tool install .      # installs the mailhdr command from this checkout
```

To run from the checkout without installing it, use `uv run mailhdr ...`.

pip installs it into the active Python 3.12 or later environment. mailhdr is not on PyPI;
install from the GitHub URL or a local checkout:

```sh
pip install git+https://github.com/edygert/mailhdr        # or ...mailhdr@<ref>
pip install .                                              # from a local checkout
pip install --force-reinstall git+https://github.com/edygert/mailhdr   # update to the latest commit
```

## Usage

```
mailhdr [-f text|jsonl] [-o OUT] [--files-from LIST [-0]] [-r] [-g]
        [--mbox-split strict|stdlib] [FILE ...]
```

`FILE` is a path, or `-` for stdin. `-` may be given at most once. With no `FILE` and no
`--files-from`, mailhdr reads stdin. If stdin is a terminal, that is a usage error instead, so
mailhdr does not wait for typed input.

| Option | Meaning |
|---|---|
| `-f text` (default) | Terminal report, 1 section per message |
| `-f jsonl` | 1 JSON object per message, 1 object per line, ASCII-only |
| `-o OUT` | Write the output to `OUT` (UTF-8) instead of stdout |
| `--files-from LIST` | Read input paths from the file `LIST`, 1 per line. `-` reads the list from stdin. See [Many files](#many-files) |
| `-0`, `--null` | The paths in `LIST` are separated by NUL bytes, as `find -print0` writes them |
| `-r`, `--recursive` | Process every regular file in a directory and its subdirectories |
| `-g`, `--glob` | Expand a `FILE` argument that contains `*`, `?`, or `[` as a pattern |
| `--mbox-split strict` (default) | A `From ` line separates 2 messages only when it is at offset 0 or directly follows an empty line, and the next line is a header field (`^[\x21-\x39\x3b-\x7e]+:`). A body line that starts with an unescaped `From ` therefore does not split a message. |
| `--mbox-split stdlib` | Split as Python's `mailbox.mbox` does: every line that starts with `From ` starts a message, whether or not an empty line precedes it |
| `--version` | Print `mailhdr 0.6.0` |

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Every input was read |
| 2 | An input could not be read, the arguments were invalid, or the output could not be written (including a closed stdout pipe) |

These input errors are reported on stderr, and the remaining inputs are still processed:

- an input that cannot be read;
- an input of 0 bytes (`empty input (0 bytes)`). It holds no message, so no report is written
  for it;
- a directory given without `-r` (`Is a directory (use -r)`);
- a directory that `-r` cannot read;
- a `-g` pattern that matches no file (`no files match`).

The exit code is then 2. If `--files-from LIST` cannot be read, no input is processed.

Examples:

```sh
mailhdr message.eml                          # text report
mailhdr -f jsonl mailbox.mbox -o out.jsonl   # 1 line per message
mailhdr < message.eml                        # read stdin; same as: mailhdr - < message.eml
mailhdr -f jsonl *.eml | jq -c '.auth[] | select(.method == "dmarc")'
```

### Many files

Each of these commands runs a single mailhdr process for all the files, so `-o OUT` holds the
records of every input.

```sh
mailhdr -f jsonl evidence/*.eml               # the shell expands the pattern
mailhdr -f jsonl -g 'evidence/*.eml'          # mailhdr expands the pattern
mailhdr -f jsonl -r evidence/                 # every regular file under evidence/
find evidence -type f -print0 | mailhdr -f jsonl --files-from - -0
ls evidence/*.eml | mailhdr -f jsonl --files-from -
```

`-r DIR` processes the files of a directory, then its subdirectories, each in code-point order.
Hidden names are included. Symbolic links and special files found in the walk are not
followed. Each one is reported on stderr as `skipped (not a regular file)`, and the exit code
does not change. A symbolic link given directly as `FILE` is opened.

`--files-from LIST` paths are processed after the `FILE` arguments, in list order:

- Only the separator (LF, or NUL with `-0`) is removed. A CR stays part of the name.
- Empty entries are ignored.
- A name that is not valid UTF-8 is accepted and names its file.
- An entry `-` is the file `./-`, not stdin.
- Entries are never expanded as patterns, even with `-g`.
- `--files-from -` cannot be combined with a `-` FILE, because both would read stdin.

A file name that contains a newline needs `find -print0` and `-0`.

`-g` matters when no shell expands the pattern: a quoted pattern, a script variable, or the
Windows `cmd.exe` and PowerShell, which pass `*.eml` unchanged. It also avoids the operating
system's command-line length limit (`Argument list too long`): the shell passes 1 pattern, not
every name. Without `-g`, every `FILE` is opened as written, so a missing `msg[1].eml` is an
error and is never replaced by `msg1.eml`. `-g` uses Python's `glob.glob`, which differs from
bash:

- `{a,b}` and `~` are not expanded;
- `[!a]` works, `[^a]` does not;
- `**` acts as `*`;
- matches are sorted by code point (`B.eml` before `a.eml`), not by the locale's collation
  order.

A name that starts with `.` matches only a pattern that starts with `.`, as in bash.

`xargs` also works, for example `ls evidence/*.eml | xargs -d '\n' -r mailhdr -f jsonl`, with
these constraints:

- Give `-r`. Without it, an empty list still runs mailhdr once. Its stdin is then empty, which is
  reported as `empty input (0 bytes)`, and `xargs` exits 123.
- Give `-0` (with `find -print0`) or `-d '\n'`. The default `xargs` splits names at spaces and
  interprets quotes.
- Do not give `-o OUT`. `xargs` runs mailhdr once per batch of names, and each run empties
  `OUT`. Redirect the output of the whole `xargs` command instead.
- Do not give `-P` when the runs write to 1 pipe or file. A JSON line can be longer than the
  4,096 bytes (`PIPE_BUF` on Linux) that a pipe writes as 1 unit, so lines from different runs
  are mixed together. Give each run its own `-o` file, or use GNU `parallel`, which collects the
  output of each run before printing it.

### Text report

Each message is 1 section that starts with a line of 100 `=` characters. No line is longer than
100 columns. A list of items (authentication properties, the HELO/rDNS/IP of a hop) wraps
between items onto an indented line. A single value that does not fit is truncated and ends in
`...(+N chars)`, where N is the number of characters omitted; an artifact value is truncated at
48 columns. The JSON Lines output keeps every value in full. The section contains, in this
order:

1. the source: the input path, the mbox separator line and its byte offset (mbox input only),
   the `Message-ID` (`AMBIGUOUS` with every value when the message has more than 1), and the
   `Date` and `Subject` header text as written; a Subject whose RFC 2047 encoded words all
   decode is also shown decoded, on a line marked `(decoded)`;
2. `ADDRESSES`: 1 line per mailbox, `header  "display name" <address>`, with `LENIENT` after a
   mailbox read by the fallback parser, `<>  (null reverse-path)`, or `(no mailbox)` with the
   raw value;
3. `RECEIVED`: 1 block per hop, oldest first. The first line has the hop number, the UTC time,
   and the delay from the previous hop (`+1 s`). Then `from` (the HELO, rDNS, and IP, each
   labeled; the from-clause comments when they hold more than those values, such as
   `may be forged`), `by`, `with` (protocol, `id`, `for`), and `tls` (`yes` or `no` with the
   text that states it, or `-`). A hop whose header mail-parser could not split shows the raw
   header instead. The date text as written is shown when the date has no offset or a parse
   error, and each parse error is a line starting with `!` inside its hop;
4. `AUTHENTICATION RESULTS`: grouped by the header they came from. Each group starts with the
   header name, the ARC instance (`i=N`), `recorded by`, and `LENIENT` with its reason; each
   result line has the method (with its version, as in `dkim/1`), the result, the reason, and
   the properties. An ambiguous property is shown as `key=AMBIGUOUS[value 1 | value 2]`;
5. `DKIM SIGNATURES`: 1 block per signature with `d=`, `s=`, `a=`, the `t=` and `x=` times, whether
   `From` is in `h=` (`-` when `h=` is absent or ambiguous), and `h=`, followed by a `!` line for
   `LENIENT` and for each ambiguous tag;
6. `ARTIFACTS`: grouped by type (ip, email, hostname, url, mailer), with the IP class for `ip`,
   the header of the first occurrence, and `FREE TEXT` on an IP found only in free text. A URL
   is shown as written; its parsed query parameters are in the JSON Lines output only
   (`artifacts[].query_params`);
7. `OTHER HEADERS`: every header not shown in sections 1 to 6, 1 line each, in file order, as
   `name  value`. Left out: `Message-ID`, `Date`, `Subject`, `Received`, the address headers,
   and each `Authentication-Results`, `ARC-Authentication-Results`, `ARC-Seal`,
   `Received-SPF`, or `DKIM-Signature` header that produced at least 1 result or signature. A
   header whose values also appear under `ARTIFACTS` (for example `User-Agent`) is still
   listed. The value is the header text as written, with each run of whitespace (folds
   included) replaced by 1 space. An empty value is shown as `(empty)`. With sections 1 to 7
   together, the text report shows the content of every header field in `headers_raw`.

An absent or unknown value is shown as `-`. Flags are in capitals: `LENIENT`, `AMBIGUOUS`,
`FREE TEXT`, `CONTRADICTORY`. A timestamp with no offset is shown with the suffix ` (no zone)`.

Header values are untrusted. Before printing, the text report escapes every character of the
Unicode categories Cc, Cf, Cs, Co, Zl, and Zp (controls including ESC, CR, LF, and TAB;
bidirectional overrides; zero-width characters) as `\xNN` (code point below U+0100), `\uNNNN`,
or `\UNNNNNNNN`. A raw header byte 0x80..0xFF is decoded as UTF-8 where it forms a valid
sequence and is otherwise written as `\xNN`.

Text report for `tests/fixtures/spoofed.eml`, with the artifact list cut from 15 lines to 6
(the `=` line is shortened here):

```
==========
tests/fixtures/spoofed.eml
  Message-ID  <deadbeef@example.biz>
  Date        Sun, 15 Nov 2026 13:29:00 +0000   (header text as written)
  Subject     Urgent: verify your account   (header text as written)

ADDRESSES
  Return-Path  <bounce@example.biz>
  From         "security@example.com" <alerts@example.biz>
  Reply-To     <collect@example.info>
  To           <victim@example.net>

RECEIVED  3 hops, oldest first, times in UTC
  1  2026-11-15 13:30:00
     from helo localhost   rdns localhost   ip 127.0.0.1
     by   bank-secure.example.biz
     with ESMTP   id CCC333
     tls  -
  2  2026-11-15 12:05:00   -5100 s
     from helo bank-secure.example.biz   rdns unknown   ip 203.0.113.200
     by   mx.example.net
     with ESMTP   id BBB222   for victim@example.net
     tls  -
  3  2026-11-15 12:00:00   -300 s
     from helo mx.example.net   rdns mx.example.net   ip 198.51.100.2
     by   mbox.example.net
     with ESMTP   id AAA111   for victim@example.net
     tls  -

AUTHENTICATION RESULTS  as recorded in the headers; not verified
  Authentication-Results   recorded by mx.example.net
    dkim   fail      reason="signature verification failed" header.d=example.biz header.s=s1
    spf    softfail  smtp.mailfrom=bounce@example.biz
    dmarc  fail      header.from=example.com

DKIM SIGNATURES  not verified
  1  d=example.biz   s=s1   a=rsa-sha256
     signed at    2025-11-15 12:00:00 (t=)   expires - (x=)
     From signed  no
     h=           to:subject:date

ARTIFACTS  15; header of first occurrence
  ip        198.51.100.2   documentation  Received
            203.0.113.200  documentation  Authentication-Results
            127.0.0.1      loopback       Received
  email     bounce@example.biz    Return-Path
            victim@example.net    Received
  hostname  example.biz              Return-Path
```

A hop with parse errors (from `tests/fixtures/malformed_received.eml`):

```
  2  no timestamp
     raw  from broken.example.com (broken.example.com [203.0.113.31] by good.example.n...(+71 chars)
     tls  -
     !    received_unparsed: mail-parser split no clause from the header
     !    received_header_defect: unclosed-comment (recovered=false)
```

### JSON Lines

Each line is 1 `Report` object, converted with `dataclasses.asdict` (classes in
`src/mailhdr/model.py`). Datetimes are ISO 8601 strings: a timestamp whose date states an
offset or a known zone name is converted to UTC and ends in `+00:00`; any other timestamp is the
wall-clock time written in the header, with no offset. IP addresses are strings.

| Key | Contents |
|---|---|
| `source` | The input path, or `-` for stdin. For an mbox, `PATH#N`, where N is the message number counted from 1. |
| `message_ids` | The value of every `Message-ID` header, in file order, with comments removed. More than 1 entry means the message identifier is ambiguous; an empty list means the message has none. |
| `subjects` | 1 object per `Subject` header, in file order: `raw decoded`. `raw` is the value as written. `decoded` is the value unfolded, without its leading whitespace, with every RFC 2047 encoded word decoded with its stated charset; it is `null` when an encoded word does not decode (unknown charset, or bytes not valid in that charset). More than 1 entry means the subject is ambiguous; an empty list means the message has none. |
| `mbox_from_line`, `mbox_offset` | For a message from an mbox: the separator line as written (without its line ending) and its byte offset in the input, so that the split can be checked against the input file. `null` for a single message. |
| `hops` | 1 object per Received header, oldest first: `index`, `raw`, `from_helo`, `from_rdns`, `from_ip`, `from_comments`, `by_host`, `with_proto`, `tls`, `tls_evidence`, `id`, `for_addr`, `timestamp`, `timestamp_raw`, `delay_s`, `parse_errors` |
| `auth` | 1 object per recorded result: `source_header`, `method`, `result`, `raw`, `recorded_by`, `method_version`, `reason`, `properties`, `duplicate_properties`, `arc_instance`, `lenient`, `header_index`, `verified` |
| `dkim` | 1 object per DKIM-Signature header: `raw`, `tags`, `duplicate_tags`, `lenient`, `version`, `algorithm`, `canonicalization`, `domain`, `selector`, `signed_at`, `expires_at`, `signed_headers`, `body_hash`, `from_signed`, `header_index`, `verified` |
| `addresses` | 1 object per mailbox in From, Sender, Reply-To, To, Cc, Bcc, the `Resent-*` address headers, and Return-Path: `header`, `raw`, `display_name`, `address`, `local_part`, `domain`, `lenient` |
| `artifacts` | 1 object per `(type, value)` pair: `type`, `value`, `source_header`, `ip_class`, `free_text`, `query_params` |
| `headers_raw` | Every header as a 2-element array `[name, raw value]`, in file order. The raw value is the field body exactly as written after the colon (RFC 5322 section 2.2): leading whitespace and folds (CRLF or LF followed by a space or tab) are kept; only the line terminator that ends the field is removed. `hops[].raw`, `addresses[].raw`, and `subjects[].raw` are the same string as the `headers_raw` value they come from. |

`hops[].parse_errors` codes:

| Code | Meaning |
|---|---|
| `received_unparsed` | mail-parser split no clause from the header |
| `received_header_defect: REASON (recovered=true\|false)` | a mail-parser Received defect |
| `received_date_unparsed` | the date text did not parse; `timestamp` is `null` |
| `received_date_no_zone` | the date has no zone; `timestamp` has no offset |
| `received_date_invalid_zone` | the zone is neither `+hhmm`/`-hhmm` nor a name (`+5`, `+530`); `timestamp` has no offset |
| `received_date_unknown_zone` | the zone is a name whose meaning is not known (`CEST`, `BST`, the military letters other than `Z`); `timestamp` has no offset |
| `received_date_nonstandard` | the date parsed, but is not RFC 5322 date-time syntax (`MM/DD/YYYY`, ISO 8601, fractional seconds, text after the zone, a 12-hour time, an offset written with a colon) |
| `received_date_weekday_mismatch` | the weekday is not the weekday of the date as written (RFC 5322 section 3.3), so the date contradicts itself; `timestamp` holds the calendar date as written and `delay_s` is `null` for this hop and the next |
| `received_from_ip_nonstandard` | the `from` clause contains an IP in a position RFC 5321 does not define for the connecting address (`from host [ip]` outside the TCP-info comment, `(ip:port)`); `from_ip` is `null` |

Other field values:

- `hops[].from_rdns`: the rDNS name as written, including `unknown`, which Postfix and qmail
  write when the reverse lookup found no name. `from_comments`: the comments of the `from`
  clause as written (for example sendmail's `may be forged`).
- `hops[].tls`:
  - `true`: the header states that TLS was used.
  - `false`: the header states that no TLS was used (`TLS-CIPHER: <none>`).
  - `null`: the header states neither, or states both. A missing statement does not show that
    TLS was absent.

  A TLS statement is 1 of the following:
  - a `with` value that is an RFC 3848 TLS protocol type (`ESMTPS`, `ESMTPSA`, and the LMTP and
    UTF8 forms), `HTTPS`, or a value with a `/TLS` component;
  - a comment that names the negotiated protocol or cipher (`version=TLS1_3`, `using TLSv1.3`,
    `cipher=`, Exim's `TLSv1:DES-CBC3-SHA:168`, `TLS-CIPHER: NAME`).

  `tls_evidence` holds the stating text. When the header states both, it holds both statements,
  separated by `; `.
- `hops[].delay_s`: seconds since the previous hop; `null` for the first hop and when either
  timestamp is missing, has no offset, or is contradicted by its weekday. A negative value means
  the hop's timestamp is earlier than the previous hop's.
- `auth[].header_index`, `dkim[].header_index`: the 0-based position, in `headers_raw`, of the
  header the result or signature came from; results with the same `header_index` came from 1
  header.
- `auth[].recorded_by`: the authserv-id (Authentication-Results and ARC-Authentication-Results)
  or the `receiver=` key (Received-SPF); `null` when the header names none in that position. It
  is always `null` for ARC-Seal, which states its signing domain in `d=` (in `properties`) and
  no authserv-id. No host name is read from a Received-SPF comment, which is free text.
- `auth[].lenient`: `true` when the Authentication-Results or ARC-Authentication-Results value
  is not RFC 8601 section 2.2 syntax. Examples: no authserv-id, an `action=` key (Exchange
  Online), a `/` in an unquoted property value (`header.b=Ab/cd`), a trailing `;`, RFC 2047
  encoded words. For ARC-Seal, `true` when a tag name occurs more than once (RFC 6376
  section 3.2). Always `false` for Received-SPF, whose syntax is not checked.
- `auth[].duplicate_properties`, `dkim[].duplicate_tags`: a key or tag that occurs more than
  once with different values is ambiguous. It is left out of `properties`/`tags`, all its values
  are listed here, and the field derived from it is `null` (for example `dkim[].domain` when
  `d=` has 2 values, or `auth[].result` when an ARC-Seal has 2 `cv=` values). `dkim[].lenient`
  is `true` when any tag name occurs more than once. `dkim[].from_signed` is `null` when `h=` is
  absent or ambiguous.
- `addresses[].address`: an addr-spec. `""` for the null Return-Path `<>`. `null` when no
  mailbox could be parsed, for example a value that holds only a display name or a local part
  (`John Doe`, `MAILER-DAEMON`), or a value with an unclosed quoted string or comment.
- `addresses[].raw`: the header value as written.
- `addresses[].lenient`: `true` when the fallback parser in `src/mailhdr/addresses.py` read the
  value. The fallback parser is used when the address is not an RFC 5322 addr-spec, or when
  Python's strict `email.utils.getaddresses` rejected the value. When part of the value yields
  no mailbox, the fallback parser records no display name, because that part may belong to the
  display name.
- `artifacts[].type`: `ip`, `email`, `hostname`, `url`, or `mailer`. `artifacts[].ip_class`
  (for `ip` only): `global`, `private`, `loopback`, `link-local`, `documentation` (RFC 5737,
  RFC 3849, RFC 9637), or `reserved`.
- `artifacts[].free_text` (for `ip` only):
  - `true`: every occurrence of the address is a pattern match in free header text, where a
    dotted quad can also be a version number or an identifier.
  - `false`: at least 1 occurrence is in a position that states an IP address: a hop's
    `from_ip`, an address literal `[...]`, a client-address header such as
    `X-Originating-IP`, or a `client-ip=`, `smtp.remote-ip=`, or `smtp.client-ip=` value.
- `artifacts[].query_params` (for `url` only; `null` for other types): 1 object per
  `&`-separated field of the URL's query, in URL order, with fields `name`, `value`,
  `name_decoded`, `value_decoded`. The text report does not show query parameters.
  - The query is the text after the first `?` and before the first `#`. A `?` inside the
    fragment does not start a query.
  - A repeated name gives 1 object per occurrence.
  - `name` and `value` are as written. `value` is `null` when the field has no `=` (`?flag`),
    and `""` for `?flag=`.
  - The `_decoded` fields have each `%XX` sequence decoded as UTF-8 (RFC 3986 section 2.1). A
    byte sequence that is not UTF-8 is held as the surrogates described below.
  - `+` is not decoded to a space: RFC 3986 gives it no meaning, and the URL does not state
    whether it uses HTML form encoding.
  - Empty fields (`a=1&&b=2`) are not listed. `;` is not a separator.
  - An empty list means the URL has no query, or an empty one.
- `artifacts[]` deduplication: an email address compares its domain case-insensitively and its local
  part exactly (RFC 5321 section 2.4); a hostname compares case-insensitively. Each value is
  reported as written at its first occurrence.

Raw header bytes 0x80..0xFF: Python's `compat32` parser decodes each such byte, including each
byte of a valid UTF-8 sequence, as the lone surrogate U+DC80..U+DCFF. JSON Lines output writes
each as the escape `\udc80`..`\udcff`. A consumer recovers the original bytes with
`value.encode("utf-8", "surrogateescape")`. Decoded fields, such as RFC 2047 display names, hold
ordinary characters, written as `\uNNNN` escapes. An RFC 2047 encoded word whose charset is
unknown, or whose bytes are not valid in its charset, is kept as written; no character is
substituted. DuckDB rejects the `\udc80`..`\udcff` escapes; step 3 of `docs/duckdb.md` converts
them.

`docs/duckdb.md` lists the steps to import JSON Lines output into a DuckDB database and query it
with SQL.

## Library use

Add `mailhdr` to a project (Python 3.12 or later) with
`uv add git+https://github.com/edygert/mailhdr` or
`pip install git+https://github.com/edygert/mailhdr` (append `@<ref>` to pin a release tag or
commit). `python -m mailhdr` runs the same command-line interface as `mailhdr`.

```python
import mailhdr

for report in mailhdr.iter_reports("mailbox.mbox"):   # 1 Report per message; mbox auto-detected
    print(report.source, report.message_ids)
    for hop in report.hops:
        print(hop.index, hop.from_ip, hop.timestamp)
    for result in report.auth:
        print(result.method, result.result)
    row = mailhdr.report_to_dict(report)              # the JSON Lines object as a dict

report = mailhdr.analyze_bytes(raw_bytes, source="imap:INBOX/42")   # 1 message in memory
```

Public API (the names in `mailhdr.__all__`):

| Name | Purpose |
|---|---|
| `iter_reports(path, mbox_split="strict")` | Yield 1 `Report` per message in a file; `-` reads stdin. An mbox is detected and split as the CLI does, and `Report.source` is `path#N` |
| `iter_reports_bytes(data, source="<bytes>", mbox_split="strict")` | The same for in-memory bytes; `Report.source` is `source` or `source#N` |
| `analyze_bytes(raw, source="<bytes>")` | The `Report` for 1 message; no mbox detection |
| `Report`, `Hop`, `AuthResult`, `DkimSig`, `Address`, `Artifact`, `QueryParam`, `Subject`, `IpClass` | The result dataclasses and enum (`src/mailhdr/model.py`) |
| `report_to_dict(report)` / `report_to_json(report)` | The JSON Lines object as a JSON-compatible `dict` / as a compact JSON string. `json.loads(report_to_json(r)) == report_to_dict(r)` |
| `write_jsonl(reports, out)` / `write_text(reports, out)` / `format_report(report)` | The CLI's 2 output formats, written to a text stream or returned as a string |
| `MboxSplit` | `STRICT` / `STDLIB`, the 2 `--mbox-split` modes |
| `LoaderError` | Raised when an input file cannot be read, or holds 0 bytes |
| `__version__` | The package version string |

The submodules (`mailhdr.hops`, `mailhdr.auth`, `mailhdr.loader`, and the others) can be
imported, but they are internal: their names and signatures can change in any release.

`iter_reports` and `iter_reports_bytes` are generators. They parse 1 message per iteration step,
and a `LoaderError` for an unreadable or 0-byte file is raised on the first iteration step, not at
the call. Unlike the CLI, the library does not catch `LoaderError` and continue with the next
input. `iter_reports_bytes` and `analyze_bytes` accept 0 bytes and return a report with every
field empty, as in 0.5.1.

The library does not configure logging. mail-parser writes warnings (for example
`Email content 'report' not handled`) through the `mailparser` logger. The CLI sets that logger
to `ERROR`; a library caller that wants the same suppresses them with
`logging.getLogger("mailparser").setLevel(logging.ERROR)`.

## Tests

```sh
uv sync                                                  # create .venv with mailhdr and pytest
uv run pytest                                            # unit and vector tests; corpus tests skipped
scripts/fetch-corpora.sh                                 # download the 4 corpora to ~/mail-corpora
MAILHDR_CORPUS_DIR=~/mail-corpora uv run pytest -m corpus  # corpus tests only
```

`scripts/fetch-corpora.sh` downloads the corpora described under "External corpora" below
into `$MAILHDR_CORPUS_DIR` (default `~/mail-corpora`), verifies every file against
`scripts/corpora.sha256`, and extracts the spamassassin archives. It needs `bash`, `curl`,
`tar` with bzip2 support, `sha256sum`, and `seq`, and downloads 565 files (66,493,717 bytes)
from `spamassassin.apache.org`, `monkey.org`, and `raw.githubusercontent.com`. A file that
already exists with a non-zero size is not downloaded again, so an interrupted run can be
restarted. The script exits with a non-zero status when a download fails or a checksum differs.
A checksum difference means the upstream file changed; for example, `nazario/phishing-2025` is
a current-year file that its publisher can extend. The corpus test counts then no longer apply.

## License

MIT. See `LICENSE`. The third-party files under `tests/fixtures/thirdparty/` keep their upstream
licenses (Apache-2.0, MIT, and PSF License Version 2); see
`tests/fixtures/thirdparty/ATTRIBUTION.md` and `tests/fixtures/thirdparty/LICENSES/`.

### Third-party software

`mailhdr` depends on [SpamScope/mail-parser](https://github.com/SpamScope/mail-parser)
`4.12.0` (Apache-2.0), which parses each message and splits each Received header into its
clauses. mail-parser is installed as a dependency and is not copied into this repository.

## Test data sources

### Committed fixtures (`tests/fixtures/`)

| Files | Source | License |
|---|---|---|
| `gmail.eml`, `o365_exchange.eml`, `postfix.eml`, `sendmail.eml`, `qmail.eml`, `spoofed.eml`, `malformed_received.eml`, `ipv6_hops.eml`, `unescaped_from.mbox` | Written for this project. Synthetic headers. Sender and recipient addresses use `example.*` domains, and external hop addresses are RFC 5737 / RFC 3849 documentation addresses. Exceptions, which imitate the real header formats: `gmail.eml` names the Google hosts `mx.google.com` and `google.com` and has 2 addresses in `2002::/16`; `o365_exchange.eml` has 3 addresses in Microsoft's `2603:10b6::/32`. Internal hops use RFC 1918 and loopback addresses. | MIT (this project) |
| `sample.mbox` | Generated from the 8 synthetic `.eml` files above with the stdlib `mailbox.mbox` class. | MIT (this project) |
| `thirdparty/mailparser_*.eml` (5 files) | [SpamScope/mail-parser](https://github.com/SpamScope/mail-parser) `tests/mails/`, copied unmodified | Apache-2.0 |
| `thirdparty/cpython_*.eml` (2 files) | [python/cpython](https://github.com/python/cpython) `Lib/test/test_email/data/`, copied unmodified | PSF License Version 2 |
| `thirdparty/stalwart_received.json`, `stalwart_date.json`, `stalwart_address.json` | [stalwartlabs/mail-parser](https://github.com/stalwartlabs/mail-parser) `resources/`, copied unmodified: 202 Received values, 84 dates, and 141 address values, each with stalwart's expected parse | MIT (upstream dual Apache-2.0 OR MIT) |
| `thirdparty/gmime_authentication_results_vectors.tsv` | [jstedfast/gmime](https://github.com/jstedfast/gmime) `tests/data/authentication-results/vectors.tsv`, copied unmodified: 177 Authentication-Results values (inputs from MimeKit), each with GMime's expected parse or rejection | MIT (© .NET Foundation and Contributors) |

### External corpora (not committed)

The corpus tests (`@pytest.mark.corpus`, in `tests/test_corpus.py`) read real mail from
`$MAILHDR_CORPUS_DIR`, with 1 subdirectory per corpus. They are skipped when that variable is
unset, and each is skipped when its subdirectory is absent. The corpora are not committed or
redistributed: they contain personal data, live malware attachments, and live phishing URLs.
Read them only through the parser. Do not open them in a mail client or browser.

The corpora were downloaded on 2026-11-27. Sizes are `du -sb` measurements of each
subdirectory. `scripts/fetch-corpora.sh` downloads exactly these files.

| Subdirectory | Source | Files | Size on disk | Messages | License |
|---|---|---|---|---|---|
| `spamassassin/` | Apache SpamAssassin public corpus, <https://spamassassin.apache.org/old/publiccorpus/> | `20030228_easy_ham.tar.bz2`, `20030228_easy_ham_2.tar.bz2`, `20030228_hard_ham.tar.bz2`, `20030228_spam.tar.bz2`, `20030228_spam_2.tar.bz2` (6,963,337 bytes compressed), extracted in place | 40,421,796 bytes (archives plus extracted files) | 6,047 | Apache SpamAssassin public corpus terms (see `readme.html` at the source URL) |
| `nazario/` | Jose Nazario phishing corpus, <https://monkey.org/~jose/phishing/> | `phishing-2024`, `phishing-2025`, `20051114.mbox` (mbox format), plus the corpus `LICENSE.txt` | 38,317,992 bytes | 1,322 | CC BY 4.0 |
| `phishing_pot/` | [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), directory `email/` at commit `78be141545ed9e56eefb857808ac78e83eb81b81` | The 500 highest-numbered files at that commit, `sample-12365.eml` through `sample-12864.eml`, plus the repository `LICENSE` | 21,002,545 bytes | 500 | CC BY-NC 4.0 |
| `hunny/` | Hunny Software MIME samples, as copied into [stalwartlabs/mail-parser](https://github.com/stalwartlabs/mail-parser) `resources/eml/legacy/` (commit `267239755e5a7a60c2a0c6eecb18c71dffbe7e95`). The original `samples.zip` page at hunnysoft.com returns HTTP 404. | The 54 `.eml` files (`000.eml` through `053.eml`) plus `COPYING`; stalwart's `.json` expected-result files are not fetched | 226,727 bytes | 54 | Copyright © 2010 Hunny Software, Inc.; no license stated (`COPYING`) |

Each corpus test runs the full analysis over every message in its subdirectory. The corpus
license files (`LICENSE`, `LICENSE.txt`, `COPYING`), the spamassassin `.tar.bz2` archives, and
the spamassassin `cmds` files are excluded. Each test asserts 0 unhandled exceptions, and that
the message count, the Received header count, and the parsed-hop count (hops without the
`received_unparsed` parse error) equal the counts in `docs/evaluation.md`:

| Corpus | Messages | Received headers | Parsed hops |
|---|---|---|---|
| spamassassin | 6,047 | 32,588 | 32,577 |
| nazario | 1,322 | 3,947 | 3,945 |
| phishing_pot | 500 | 2,117 | 2,117 |
| hunny | 54 | 0 | 0 |

### Parser test vectors (`tests/test_vectors.py`)

The stalwart and GMime vector files above run in the default test suite. Their expected values
record what the upstream parser returns, not a reference for correct parsing: stalwart's are
snapshots of stalwart's own output, and some of them are not the value the header states (for
example month 13). Where `mailhdr` and an expected value differ, `mailhdr` follows the RFCs.

For each vector set, the tests assert 2 things:

1. Every input is processed without an exception.
2. For each compared field, the number of inputs where `mailhdr` gives the expected value equals
   the count recorded on 2026-11-27.

A change in parsing behavior on these inputs therefore fails assertion 2 until the recorded count
is updated. The compared fields, by vector set:

- stalwart Received values: the `by` host, the from IP, and the date
- stalwart dates: the date
- stalwart address values: the list of mailbox addresses
- GMime Authentication-Results values: the method and result pairs

`docs/evaluation.md` lists the counts and classifies every disagreement as an upstream error, a
different rule, or a `mailhdr` gap.

`docs/evaluation.md` records the base-library evaluation and the parse results for each corpus.
