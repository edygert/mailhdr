# Base-library evaluation and corpus results

This document records why `mailhdr` is built on mail-parser, the mail-parser behaviors that
`mailhdr` corrects, and the parse results of `mailhdr` 0.1.0 on the committed fixtures and the 3
external corpora described in `README.md`. All measurements were taken on 2026-11-27.

## Base library: `mail-parser==4.12.0`

mail-parser (Apache-2.0, 0 runtime dependencies) is the base library. decode-spam-headers was
evaluated and is not used: no code or tables are taken from it.

| | mail-parser | decode-spam-headers |
|---|---|---|
| Version | 4.12.0 (PyPI) | git `7a3b958` (2025-04-17), no releases |
| License | Apache-2.0 | MIT |
| Runtime dependencies | 0 (`extract-msg` only in the optional `outlook` extra) | 6 direct (`python-dateutil tldextract packaging dnspython requests colorama`); 14 packages installed in total |
| Size | 5,813 lines across 12 modules | 6,931 lines in 1 script |
| Network imports | 0 (`socket`, `urllib`, `http`, `dns`, `requests`, `ssl`, `smtplib`, `asyncio`); `subprocess` is used only to run `msgconvert` | `requests`, `dns.resolver`, `socket`; `tldextract` fetches the Public Suffix List over HTTPS |
| Received headers on the 8 synthetic fixtures | hop count equals header count on 8 of 8 | Received-flow test raised an exception on 6 of 8 |
| Network access under `unshare -rn` | none attempted | with `-R` (`--dont-resolve`), `tldextract` attempted 2 HTTPS fetches |

Conditions of the comparison: each tool was installed in its own venv with Python 3.10.17, and
every run executed under `unshare -rn` (a new user namespace and a new network namespace that
contains only a loopback interface in the down state) with `python -I`.

decode-spam-headers results, run with `-R -N -f json` on the synthetic fixtures:

| Fixture | Received-flow test | Tests reported |
|---|---|---|
| gmail | exception: `Invalid version: '4XyZ1234AbC'` | 7 |
| ipv6_hops | exception: `Invalid version: '4Ww6Vv5Uu4'` | 5 |
| malformed_received | exception: `Unknown string format: Someday, 99 Smarch …` | 5 |
| o365_exchange | ok | 11 |
| postfix | exception: `Invalid version: '4Ab3Cd5Ef6'` | 8 |
| qmail | ok | 7 |
| sendmail | exception: `Invalid version: '5ACFa0Zz001100'` | 6 |
| spoofed | exception: `Invalid version: 'CCC333'` | 9 |

- The `Invalid version` exceptions occur because the script passes the SMTP queue-ID token to
  `packaging.version.Version`, which raises `InvalidVersion` for a string that is not a PEP 440
  version.
- The 2 attempted fetches went to `publicsuffix.org` and `raw.githubusercontent.com`. After name
  resolution failed, `tldextract` used its bundled Public Suffix List snapshot.
- Its IPv4 extraction reported `026.11.10.08`, a substring of the Gmail SMTP id
  `…2026.11.10.08.15.41`.

## mail-parser behavior and how `mailhdr` handles it

| mail-parser 4.12.0 behavior | `mailhdr` handling |
|---|---|
| `mailparser.parse_from_bytes(raw)` parses a message that has only headers. | `loader.py` passes each message's bytes to it. |
| `m.received` is a list of dicts in origin-first order (`hop` = 1 is the oldest), with keys `from by via with id for date date_utc hop delay`. `date_utc` is an ISO 8601 string, or `None` when the date did not parse. | `hops.py` converts each dict to a `Hop`. |
| `delay` is `0` (int) on hop 1 and a float number of seconds after that, and is also `0` when either adjacent timestamp is missing. | `hops.py` ignores `delay` and computes `delay_s` from the parsed timestamps; `delay_s` is `None` when either timestamp is missing or has no zone. |
| A Received header that the lexical splitter cannot parse is returned as a dict with only the keys `raw`, `hop`, `delay`. The hop is kept, so hop count equals header count. In 2 nazario messages (`phishing-2025#13` and `#30`) the value is a bare person name and `received_header_defects` has no entry for it. | `hops.py` records `received_unparsed` on every hop whose dict has only those 3 keys, independently of the defect list. |
| `m.received_header_defects` entries have keys `reason` (for example `unclosed-comment`), `recovered`, `raw`, `header`, and `occurrence`. `occurrence` is the 0-based index in file order (top first). | `hops.py` attaches each defect to hop number `len(received) - occurrence` as `received_header_defect: REASON (recovered=true\|false)`. |
| `m.received_raw` lists the raw values in file order, without the `Received:` name, with folding whitespace kept. | Used for `Hop.raw`. |
| Field values keep folding and comments: O365 `date` values contain `"\n "`; Gmail's `for` value is `<alice@example.net> (version=TLS1_3 cipher=… bits=256/256)`; Postfix's `from` value contains `(using TLSv1.3 with cipher …)`. | `hops.py` unfolds each value and separates comments from the `from`, `for`, and `with` values with `_tokens.py`. |
| A qmail `(qmail N invoked …)` header produces a hop with only `date`. | Kept as a hop with no from or by values. |
| Logger `mailparser.core` writes `WARNING Email content '<subtype>' not handled` to stderr, 1 line per unhandled MIME part. | `cli.py` sets the `mailparser` logger level to `ERROR`. |
| 607 hop dates in spamassassin and nazario, and 2 in phishing_pot, do not parse. The most frequent forms are `YYYY-MM-DD HH:MM:SS.nnnnnnnnn +ZZZZ UTC` (77) and `MM/DD/YYYY HH:MM:SS` (55); `email.utils.parsedate_to_datetime` accepts 159 of the 607. | `hops.py` tries `parsedate_to_datetime`, the same with fractional seconds removed, an ISO-form regex, and an `MM/DD/YYYY` regex. 361 spamassassin dates remain unparsed (spamware forms such as `Aug, 31 2002 5:21:52 PM +0400`) and 46 have no zone. |
| The decoded header view applies NFC normalization with `errors="ignore"`, which can drop bytes. | `headers_raw` and the authentication, address, and IOC parsers read `Message.raw_items()`, not the decoded view. `Hop.raw` is taken from `m.received_raw`; the other `Hop` fields come from mail-parser's Received dicts. |

## Synthetic fixtures: mail-parser 4.12.0 hop parsing

| Fixture | Received headers | Hops returned | Parsed hops | Received defects | Notes |
|---|---|---|---|---|---|
| gmail.eml | 3 | 3 | 3 | 0 | TLS comment in the `for` value; `X-Received` is not read as a hop |
| o365_exchange.eml | 4 | 4 | 4 | 0 | `with` = `Microsoft SMTP Server (version=…, cipher=…)`; `via` = `Frontend Transport`; `date` keeps folding |
| postfix.eml | 3 | 3 | 3 | 0 | TLS comment in the `from` value; private hop 10.20.30.40 kept |
| sendmail.eml | 3 | 3 | 3 | 0 | `(may be forged)` kept in the `from` value; the `(from user@localhost)` hop has no `from` key |
| qmail.eml | 4 | 4 | 4 | 0 | 2 qmail-invoked hops have only `date` |
| spoofed.eml | 3 | 3 | 3 | 0 | delays −5100.0 s and −300.0 s |
| malformed_received.eml | 3 | 3 | 2 | 1 (`unclosed-comment`) | hop 2 has only `raw`; hop 1 `date_utc` = None; a `DateHeaderDefect` is recorded |
| ipv6_hops.eml | 3 | 3 | 3 | 0 | `[IPv6:…]` and bare `[2001:db8:…]` forms both kept in `from` |

## Corpus results

7,869 messages: spamassassin 6,047, nazario 1,322, phishing_pot 500. The corpus license files,
the spamassassin `.tar.bz2` archives, and the spamassassin `cmds` files are excluded. The full
analysis (`mailhdr.analyze.analyze`) raised 0 exceptions.

### Received hops

Parse rate = parsed hops / Received headers. A parsed hop is one without the
`received_unparsed` parse error; mail-parser 4.12.0 and `mailhdr` give the same counts.
`tests/test_corpus.py` asserts these parse rates as minimums.

| Corpus | Received headers | Parsed hops | `received_unparsed` | `received_header_defect` | Dates unparsed: mail-parser | Dates unparsed: `mailhdr` | Dates with no zone | Parse rate |
|---|---|---|---|---|---|---|---|---|
| spamassassin | 32,588 | 32,577 | 11 | 11 | 520 | 361 | 46 | 0.9997 |
| nazario | 3,947 | 3,945 | 2 | 0 | 87 | 0 | 0 | 0.9995 |
| phishing_pot | 2,117 | 2,117 | 0 | 0 | 2 | 0 | 0 | 1.0000 |

The 11 spamassassin hops with only `raw` come from 3 header forms: values wrapped in `[...]`,
`;` used as a clause separator, and scanner stamps such as `(qfscan …): date`.

`tests/test_corpus.py` rounds the measured parse rate to 4 decimal places before comparing,
because the rates above are recorded to 4 places (spamassassin 32,577 / 32,588 = 0.99966).

### Recorded authentication results

spamassassin (2002–2003 mail) contains none of these headers.

| Corpus | Authentication-Results | ARC-Authentication-Results | ARC-Seal | Received-SPF | DKIM-Signature |
|---|---|---|---|---|---|
| nazario | 883 headers, 2,731 results | 938 headers, 2,976 results | 938 headers, 938 results | 90 headers, 90 results | 753 |
| phishing_pot | 500 headers, 1,759 results | 66 headers, 191 results | 66 headers, 66 results | 504 headers, 504 results | 69 |

- **RFC 2047-encoded values:** 60 of the 500 phishing_pot Authentication-Results values consist
  entirely of `=?utf-8?B?...?=` encoded words, which RFC 8601 does not permit. Parsed without
  decoding, they produce invalid method names such as `yng`. `auth.py` decodes them before
  parsing and keeps the encoded value in `AuthResult.raw`.
- **No `recorded_by`:** 25 results, each from a header that names no recording host:
  - 17 phishing_pot Authentication-Results results from Exchange Online headers that have no
    authserv-id;
  - 8 nazario Received-SPF results with neither a `receiver=` key nor a `host:` prefix in the
    comment (`pass (domain of paypal.com designates ...)`).
- **ARC-Seal `recorded_by`:** 3 nazario messages carry an ARC-Authentication-Results header that
  has an authserv-id and no method results (`i=1; c15o223v.mwprem.net`). `auth.py` therefore
  takes each ARC-Seal's `recorded_by` from the authserv-id of the ARC-Authentication-Results
  header with the same instance number, not from its parsed results.
- **Methods:** `spf`, `dkim`, `dmarc`, `arc`, `auth`, `compauth`, `dara` (Exchange Online, 8
  results), and `arc-seal` (the method name of each ARC-Seal result).
- 0 DKIM signatures omit `from` from `h=`.

### Address fields

1 `Address` per mailbox in From, Sender, Reply-To, To, Cc, Bcc, the `Resent-*` address fields,
and Return-Path:

| Corpus | Address objects | `lenient` | Null Return-Path (`<>`) | No mailbox (`address = None`) |
|---|---|---|---|---|
| spamassassin | 31,416 | 82 | 2 | 196 |
| nazario | 4,875 | 45 | 1 | 119 |
| phishing_pot | 2,325 | 165 | 93 | 7 |

- **Values that strict parsing rejects:** Python 3.12 `email.utils.getaddresses` in strict mode
  returns no mailbox for 230 values that contain `@` (153 phishing_pot, 47 nazario, 30
  spamassassin). The forms are an unquoted display name that contains `@`
  (`security@paypal.com <service@paypal.com>`, nazario), an unquoted `@` in the local part
  (`bounces+41288604-6786-phishing@pot=hotmail.com@em1509...`, a phishing_pot Return-Path), and
  `;` used as a list separator. The fallback parser in `addresses.py` reads 226 of the 230
  values; the 292 `Address` objects it produces have `lenient = True`.
- **Values with no mailbox:** 322. 4 contain `@`: 2 spamassassin Sender values with a numeric
  domain literal (`x@[1086695621] [ufa]`), and 2 nazario Reply-To values with text after the
  angle-addr (`cPanel on monkey.org <reply-to@dalyph.com> jose@monkey.org`). The other 318 are
  empty or contain no `@` (for example `undisclosed-recipients:;`). `raw` keeps every value.

### IOCs

Counts after per-message deduplication on `(type, value)`:

| Corpus | ip | email | hostname | url | mailer |
|---|---|---|---|---|---|
| spamassassin | 21,399 | 43,734 | 60,852 | 5,556 | 3,148 |
| nazario | 3,562 | 4,594 | 8,369 | 384 | 241 |
| phishing_pot | 3,115 | 1,334 | 5,810 | 61 | 100 |

IP classes:

| Corpus | global | private | loopback | link-local | reserved | documentation |
|---|---|---|---|---|---|---|
| spamassassin | 14,598 | 1,733 | 5,049 | 11 | 8 | 0 |
| nazario | 2,245 | 718 | 471 | 29 | 99 | 0 |
| phishing_pot | 2,027 | 502 | 544 | 0 | 42 | 0 |

### Output formats

`mailhdr -f text` and `mailhdr -f jsonl` over each corpus:

| Corpus | Messages | Exit code | stderr lines | Valid JSON Lines lines | Text sections |
|---|---|---|---|---|---|
| spamassassin | 6,047 | 0 | 0 | 6,047 | 6,047 |
| nazario | 1,322 | 0 | 0 | 1,322 | 1,322 |
| phishing_pot | 500 | 0 | 0 | 500 | 500 |

- The text output contains 0 ESC (0x1B) bytes.
- 0 `Report` objects contain a lone surrogate (a raw header byte 0x80..0xFF), so the conversion
  of such bytes is covered only by the synthetic test in `tests/test_output.py`.
