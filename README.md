# mailhdr

`mailhdr` is a command-line email header parser for forensic review of `.eml` and mbox files.
For each message it outputs:

- the Received-header hops, oldest first,
- the SPF, DKIM, DMARC, and ARC results recorded in the headers,
- the parsed DKIM-Signature tags,
- the parsed address headers,
- the IP addresses, email addresses, hostnames, URLs, and mailer strings found in the headers
  (IOCs).

Output is a terminal text report or JSON Lines. Version: 0.1.0.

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
  JSON Lines output to determine anomalies.
- **Inputs:** a single message (`.eml` or raw header text), an mbox file, or stdin (`-`). A
  file whose first line starts with `From ` is read as an mbox; any other file is read as 1
  message. Messages carved from packet captures, or stored as Outlook `.msg` files, must be
  converted to `.eml` by another tool first.

## Install

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12 or later.

```sh
uv tool install .      # installs the mailhdr command from this checkout
mailhdr --help
```

To run from the checkout without installing it, use `uv run mailhdr ...`.

## Usage

```
mailhdr [-f text|jsonl] [-o OUT] [--mbox-split strict|stdlib] FILE [FILE ...]
```

`FILE` is a path, or `-` for stdin. `-` may be given at most once.

| Option | Meaning |
|---|---|
| `-f text` (default) | Terminal report, 1 section per message |
| `-f jsonl` | 1 JSON object per message, 1 object per line, ASCII-only |
| `-o OUT` | Write the output to `OUT` (UTF-8) instead of stdout |
| `--mbox-split strict` (default) | A `From ` line separates 2 messages only when it is at offset 0 or directly follows an empty line, and the next line is a header field (`^[\x21-\x39\x3b-\x7e]+:`). A body line that starts with an unescaped `From ` therefore does not split a message. |
| `--mbox-split stdlib` | Split as Python's `mailbox.mbox` does: every line that starts with `From ` starts a message, whether or not an empty line precedes it |
| `--version` | Print `mailhdr 0.1.0` |

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Every input was read |
| 2 | An input could not be read, the arguments were invalid, or the output could not be written (including a closed stdout pipe) |

An input that cannot be read is reported on stderr, and the remaining inputs are still processed.

Examples:

```sh
mailhdr message.eml                          # text report
mailhdr -f jsonl mailbox.mbox -o out.jsonl   # 1 line per message
mailhdr - < message.eml                      # read stdin
mailhdr -f jsonl *.eml | jq -c '.auth[] | select(.method == "dmarc")'
```

### Text report

Each section contains, in this order:

1. the source and the `Message-ID`;
2. the hop table: index, UTC time, delay from the previous hop in seconds, from IP, from rDNS,
   by host, `with` protocol, TLS. Below the table, each hop's parse errors are listed, and the
   date text is shown for each hop whose date did not parse or has no zone;
3. the recorded authentication results: header, `recorded_by`, method, result, reason, and
   properties;
4. the DKIM signatures: `d=`, `s=`, `a=`, `t=`, `x=`, whether `From` is in `h=`, and `h=`;
5. the address table: header, display name, address, and the `lenient` flag;
6. the IOC table: type, value, IP class, and the first header the value was found in.

An empty value is shown as `-`. A timestamp from a date with no zone is shown with the suffix
` (no zone)`.

Header values are untrusted. Before printing, the text report escapes every character of the
Unicode categories Cc, Cf, Cs, Co, Zl, and Zp (controls including ESC, CR, LF, and TAB;
bidirectional overrides; zero-width characters) as `\xNN` (code point below U+0100), `\uNNNN`,
or `\UNNNNNNNN`. A raw header byte 0x80..0xFF is decoded as UTF-8 where it forms a valid
sequence and is otherwise written as `\xNN`.

Text report for `tests/fixtures/spoofed.eml`, with the IOC table cut from 15 rows to 4:

```
== tests/fixtures/spoofed.eml
Message-ID: <deadbeef@example.biz>

Hops: 3 (origin first; times in UTC; delay in seconds)
  #  Time (UTC)           Delay  From IP        From rDNS       By host                  Proto  TLS
  1  2026-11-15 13:30:00  -      127.0.0.1      localhost       bank-secure.example.biz  ESMTP  no
  2  2026-11-15 12:05:00  -5100  203.0.113.200  -               mx.example.net           ESMTP  no
  3  2026-11-15 12:00:00  -300   198.51.100.2   mx.example.net  mbox.example.net         ESMTP  no

Authentication results: 3 (as recorded in the headers; not verified)
  Header                  Recorded by     Method  Result    Details
  Authentication-Results  mx.example.net  dkim    fail      reason="signature verification failed" header.d=example.biz header.s=s1
  Authentication-Results  mx.example.net  spf     softfail  smtp.mailfrom=bounce@example.biz
  Authentication-Results  mx.example.net  dmarc   fail      header.from=example.com

DKIM signatures: 1 (not verified)
  d=           s=  a=          t= (UTC)             x= (UTC)  From signed  h=
  example.biz  s1  rsa-sha256  2025-11-15 12:00:00  -         no           to:subject:date

Addresses: 4
  Header       Display name          Address               Lenient
  Return-Path  -                     bounce@example.biz    no
  From         security@example.com  alerts@example.biz    no
  Reply-To     -                     collect@example.info  no
  To           -                     victim@example.net    no

IOCs: 15
  Type      Value                    IP class       First header
  email     bounce@example.biz       -              Return-Path
  ip        198.51.100.2             documentation  Received
  ip        127.0.0.1                loopback       Received
  hostname  mx.example.net           -              Received
```

### JSON Lines

Each line is 1 `Report` object, converted with `dataclasses.asdict` (classes in
`src/mailhdr/model.py`). Datetimes are ISO 8601 strings: a timestamp with a zone is in UTC and
ends in `+00:00`, and a timestamp from a date with no zone has no offset. IP addresses are
strings.

| Key | Contents |
|---|---|
| `source` | The input path, or `-` for stdin. For an mbox, `PATH#N`, where N is the message number counted from 1. |
| `message_id` | The `Message-ID` value, or `null` |
| `hops` | 1 object per Received header, oldest first: `index raw from_helo from_rdns from_ip by_host with_proto tls id for_addr timestamp timestamp_raw delay_s parse_errors` |
| `auth` | 1 object per recorded result: `source_header method result raw recorded_by reason properties arc_instance verified` |
| `dkim` | 1 object per DKIM-Signature header: `raw tags version algorithm canonicalization domain selector signed_at expires_at signed_headers body_hash from_signed verified` |
| `addresses` | 1 object per mailbox in From, Sender, Reply-To, To, Cc, Bcc, the `Resent-*` address headers, and Return-Path: `header raw display_name address local_part domain lenient` |
| `iocs` | 1 object per `(type, value)` pair: `type value source_header ip_class` |
| `headers_raw` | Every header as a 2-element array `[name, raw value]`, in file order |

Field values:

- `hops[].parse_errors`: `received_unparsed` (mail-parser split no clause from the header),
  `received_date_unparsed`, `received_date_no_zone`, and
  `received_header_defect: REASON (recovered=true|false)` (a mail-parser Received defect).
- `hops[].delay_s`: seconds since the previous hop; `null` for the first hop and when either
  timestamp is missing or has no zone. A negative value means the hop's timestamp is earlier
  than the previous hop's.
- `addresses[].address`: `""` for the null Return-Path `<>`; `null` when no mailbox could be
  parsed (`raw` keeps the value). `lenient` is `true` when Python's strict
  `email.utils.getaddresses` rejected the value and the fallback parser in
  `src/mailhdr/addresses.py` read it.
- `iocs[].type`: `ip`, `email`, `hostname`, `url`, or `mailer`. `iocs[].ip_class` (for `ip`
  only): `global`, `private`, `loopback`, `link-local`, `documentation` (RFC 5737, RFC 3849,
  RFC 9637), or `reserved`.

Raw header bytes 0x80..0xFF: Python's `compat32` parser decodes each such byte, including each
byte of a valid UTF-8 sequence, as the lone surrogate U+DC80..U+DCFF. JSON Lines output writes
each as the escape `\udc80`..`\udcff`. A consumer recovers the original bytes with
`value.encode("utf-8", "surrogateescape")`. Decoded fields, such as RFC 2047 display names, hold
ordinary characters, written as `\uNNNN` escapes.

## Tests

```sh
uv run pytest                                            # unit tests; corpus tests skipped
MAILHDR_CORPUS_DIR=~/mail-corpora uv run pytest -m corpus  # corpus tests only
```

## License

MIT. See `LICENSE`. The third-party files under `tests/fixtures/thirdparty/` keep their upstream
licenses (Apache-2.0 and PSF License Version 2); see `tests/fixtures/thirdparty/ATTRIBUTION.md`.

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

### External corpora (not committed)

The corpus tests (`@pytest.mark.corpus`, in `tests/test_corpus.py`) read real mail from
`$MAILHDR_CORPUS_DIR`, with 1 subdirectory per corpus. They are skipped when that variable is
unset, and each is skipped when its subdirectory is absent. The corpora are not committed or
redistributed: they contain personal data, live malware attachments, and live phishing URLs.
Read them only through the parser. Do not open them in a mail client or browser.

The corpora were downloaded on 2026-11-27. Sizes are `du -sb` measurements.

| Subdirectory | Source | Files | Size on disk | Messages | License |
|---|---|---|---|---|---|
| `spamassassin/` | Apache SpamAssassin public corpus, <https://spamassassin.apache.org/old/publiccorpus/> | `20030228_easy_ham.tar.bz2`, `20030228_easy_ham_2.tar.bz2`, `20030228_hard_ham.tar.bz2`, `20030228_spam.tar.bz2`, `20030228_spam_2.tar.bz2` (6,963,337 bytes compressed), extracted in place | 40,421,796 bytes (archives plus extracted files) | 6,047 | Apache SpamAssassin public corpus terms (see `readme.html` at the source URL) |
| `nazario/` | Jose Nazario phishing corpus, <https://monkey.org/~jose/phishing/> | `phishing-2024`, `phishing-2025`, `20051114.mbox` (mbox format), plus the corpus `LICENSE.txt` | 38,317,992 bytes | 1,322 | CC BY 4.0 |
| `phishing_pot/` | [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), directory `email/` | The 500 highest-numbered files, `sample-12365.eml` through `sample-12864.eml`, plus the repository `LICENSE` | 21,002,545 bytes | 500 | CC BY-NC 4.0 |

Each corpus test runs the full analysis over every message in its subdirectory. The corpus
license files, the spamassassin `.tar.bz2` archives, and the spamassassin `cmds` files are
excluded. Each test asserts:

- 0 unhandled exceptions,
- the message count in the table above,
- a Received parse rate (hops without the `received_unparsed` parse error / Received headers),
  rounded to 4 decimal places, at or above the mail-parser 4.12.0 rate in `docs/evaluation.md`:
  spamassassin 0.9997, nazario 0.9995, phishing_pot 1.0000.

`docs/evaluation.md` records the base-library evaluation and the parse results for each corpus.
