# Base-library evaluation and corpus results

This document records why `mailhdr` is built on mail-parser, the mail-parser behaviors that
`mailhdr` corrects, and the parse results of `mailhdr` 0.1.0 on the committed fixtures, the 4
third-party parser vector sets, and the 4 external corpora described in `README.md`. The
measurements were taken on 2026-11-27 and 2026-11-28.

`mailhdr` gives a field the meaning that the RFCs define for it, and records no interpreted
value where a field has no clear meaning; RFC-invalid values that it still records are flagged
(`lenient`, or a hop `parse_errors` code). The results below are stated against that rule.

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
| `m.received_raw` lists the raw values in file order, without the `Received:` name, with folding whitespace kept, but replaces each header byte 0x80..0xFF with U+FFFD (3 spamassassin hops). | `Hop.raw` is taken from `Report.headers_raw` (`loader.header_fields`), which keeps every byte; `received_raw` is used only when the 2 lists differ in length. |
| Field values keep folding and comments: O365 `date` values contain `"\n "`; Gmail's `for` value is `<alice@example.net> (version=TLS1_3 cipher=… bits=256/256)`; Postfix's `from` value contains `(using TLSv1.3 with cipher …)`. | `hops.py` unfolds each value and separates comments from the `from`, `for`, and `with` values with `_tokens.py`. |
| A qmail `(qmail N invoked …)` header produces a hop with only `date`. | Kept as a hop with no from or by values. |
| Logger `mailparser.core` writes `WARNING Email content '<subtype>' not handled` to stderr, 1 line per unhandled MIME part. | `cli.py` sets the `mailparser` logger level to `ERROR`. The library functions (`mailhdr.iter_reports` and the others) leave the logger unchanged; the caller sets its level. |
| 607 hop dates in spamassassin and nazario, and 2 in phishing_pot, do not parse. The most frequent forms are `YYYY-MM-DD HH:MM:SS.nnnnnnnnn +ZZZZ UTC` (77) and `MM/DD/YYYY HH:MM:SS` (55); `email.utils.parsedate_to_datetime` accepts 159 of the 607. | `hops.py` tries `parsedate_to_datetime`, the same with fractional seconds removed, an ISO-form regex, and an `MM/DD/YYYY` regex, after rewriting a 12-hour time and a colon offset (`-08:00`) to RFC 5322 form. 361 spamassassin dates remain unparsed (spamware forms such as `Aug, 31 2002 5:21:52 PM +0400`). |
| `date_utc` (and `email.utils`) reads an invalid numeric zone such as `+5` or `-400` as an offset in minutes, and gives no offset for a zone name it does not know (`CEST`, `BST`, military letters). | `hops.py` uses `date_utc` only for an RFC offset or no zone. A timestamp whose zone is invalid or unknown keeps its wall-clock time with no offset and gets `received_date_invalid_zone` or `received_date_unknown_zone`. |
| `email.utils` maps a 2-digit year 00–68 to 20yy and 69–99 to 19yy, and keeps a 3-digit year as is. | `hops.py` applies RFC 5322 section 4.3: 00–49 is 20yy, 50–99 is 19yy, 3 digits add 1900. |
| The decoded header view applies NFC normalization with `errors="ignore"`, which can drop bytes. | `headers_raw`, `Hop.raw`, and the authentication, address, and artifact parsers read `loader.header_fields`, which re-splits the header bytes with the same `email.feedparser` code and a `compat32` policy that keeps the leading whitespace of each value, not the decoded view; the other `Hop` fields come from mail-parser's Received dicts. |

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

## Parser test vectors (`tests/test_vectors.py`)

Every input of the 4 sets is processed without an exception: 202 stalwart Received values, 84
stalwart dates, 141 stalwart address values, and 177 GMime Authentication-Results values.

The expected values in these files record what the upstream parser returns; they are not a
reference for correct parsing. stalwart's expected values are snapshots of stalwart's own
output, and some of them are not the value that the header states. Each disagreement below is
labeled:

- **upstream error:** the expected value contradicts the RFCs or the header text;
- **different rule:** the input is not RFC syntax or has no single meaning, and the two parsers
  record it differently; `mailhdr` records no interpreted value, or records the value and flags
  it;
- **`mailhdr` gap:** the input has a clear meaning that `mailhdr` does not record.

`tests/test_vectors.py` asserts that the agreement counts below are unchanged.

| Set | Compared field | Inputs compared | `mailhdr` agrees |
|---|---|---|---|
| stalwart Received | `by` host | 178 | 173 |
| stalwart Received | from IP | 95 | 81 |
| stalwart Received | date | 180 | 169 |
| stalwart date | date, where stalwart parses it | 71 | 40 |
| stalwart date | rejection, where stalwart rejects it | 13 | 6 |
| stalwart address | list of mailbox addresses | 141 | 116 |
| GMime Authentication-Results | (method, result) pairs, where GMime parses it | 94 | 94 |

Received disagreements:
- **From IP, 14 (different rule):** the IP is not in an RFC 5321 position, and `mailhdr` records
  no `from_ip`: an `IP:port` literal (`(63.146.189.86:23198)`, `[10.225.209.19:33672]`; 5), an
  address literal outside the TCP-info comment (`from host [ip] by`; 5), an uncompressed IPv6
  address at the end of a comment, not in brackets (1), a value with an unbalanced `)` and no
  `by` clause (1), a value that starts with the comment `(from localhost [24.180.47.240])` (1),
  and an IP literal after a quoted `"("` (1).
- **`by` host, 5 (different rule):** `mailhdr` records the token as written, and stalwart removes
  characters from it: the brackets of an address literal (`[165.224.43.143]`; 2), a trailing
  comma (`st.tahina.priv.at,`; 2), and angle brackets (`<server>`; 1).
- **Date, 11:**
  - upstream error, 7: an impossible field value (month 13 or 14, second 211; 4), fractional
    seconds dropped (1), and the RFC 5322 zone names `PST` and `PDT` read as UTC (2);
  - different rule, 2: a date with no zone; stalwart assumes UTC, and `mailhdr` records the
    wall-clock time with no offset and `received_date_no_zone`;
  - different rule, 2: `mailhdr` records no timestamp for the offset `-9999` (hours outside
    00–23) and for a date that follows the characters `;_`.

Date disagreements, where stalwart parses the date (31):
- **Invalid numeric zone, 15 (different rule):** a zone that is not `+hhmm`/`-hhmm` (`+5`, `-5`,
  `+05`, `+020`, `+530`, `5`, `+02\r0`, `+1 x-`, `-+5`). `mailhdr` records the wall-clock time
  with no offset and `received_date_invalid_zone`. stalwart's expected offsets for these are
  not consistent with each other: `+5` is `+0500` in 1 vector and `+0005` in another, `+530` is
  `+0500` and `+0530`, `5` and `5+,` are `+0200`, `+3(7 +5` is `+0600`, and `+1 x-` is `-0001`.
- **Zone with no defined meaning, 3 (different rule):** military `A`, `ZZZZ`, and the POSIX
  string `EST5EDT`. stalwart assumes `+0000` or `-0500`; `mailhdr` records no offset.
- **No zone, 2 (different rule):** no zone, or only the comment `(UTC)`. stalwart assumes UTC.
- **Text after a valid offset, 3 (upstream error):** `+0200 foo-bar`, `+0200 x-y`, `+0200 foo-`.
  stalwart discards or inverts the stated offset (`+0000`, `-0200`); `mailhdr` records `+02:00`
  and flags the date `received_date_nonstandard`.
- **Zone name in lowercase, 1 (upstream error):** `est`. RFC 5322 zone names are
  case-insensitive (RFC 5234 section 2.3); `mailhdr` applies −05:00, stalwart `+0000`.
- **3-digit year, 1 (upstream error):** `1 Jul 121`. RFC 5322 section 4.3 gives 2021; stalwart
  keeps 121.
- **Not parsed by `mailhdr`, 6:** a misspelled month (`Xul`; 2, different rule: stalwart assigns
  July), out-of-range fields (`32 Jul 2003 25:61:61`; upstream error: stalwart returns the
  impossible values), a numeric month among comments (`20 11 (…) 79`; different rule), a digit
  sequence (`4 8 15 16 23 42, …`; upstream error), and a complete Received value instead of a
  date (different rule).

Date disagreements, where stalwart rejects the date (7):
- **Upstream error, 2:** a comment between the date and the time, which RFC 5322 permits
  (CFWS), and `Wed, 27 Jun 99 04:11 GMT` (seconds are optional and a 2-digit year is obsolete
  syntax that RFC 5322 section 4.3 defines).
- **Different rule, 5:** no zone (2; no offset and `received_date_no_zone`), `June` for the
  month and `01-Jan-2021` (each recorded with `received_date_nonstandard`), and `+0200; x`
  (no offset and `received_date_invalid_zone`).

Address disagreements (25):
- **Upstream error, 9:** an obsolete route kept in the address (`<@node.test:mary@example.net>`;
  RFC 5322 section 4.4 obs-route is not part of the addr-spec), whitespace kept in a domain
  (`jdoe@machine.  example`; RFC 5322 obs-domain permits CFWS around `.`), an RFC 2047 encoded
  word decoded inside an addr-spec (2; RFC 2047 section 5 forbids encoded words there, so
  `=?utf-8?q?a?=b@c.d` is a literal local part), addresses that are not in the value (`a@b.c` and
  `jane@y.z` joined into `a@b.cjane@y.z`, `a@b.comc@d.com`, `john smith john@example.com`), and
  characters removed from a local part (`a\b` as `ab`, and `"a\"b@c.d>, <e\f@g.h>` read as 2
  addresses from an unclosed quoted string).
- **A bare CR, 1 (different rule):** `x <a@b.c>,y\r<d@e.f>`. RFC 5322 section 2.2 permits CR only
  in CRLF; Python's header parser ends the field at the bare CR, so `mailhdr` gives `a@b.c`, and
  stalwart also reads `d@e.f`.
- **URIs, 5 (different rule):** `List-*` style values (`<http://…>, <mailto:…>`). stalwart
  returns the URIs; `mailhdr` returns only the `mailto:` addresses.
- **A word without `@`, 4 (different rule):** `postmaster`, `no`, `café`, and `x` from
  `postmaster (The Postmaster)` and similar values. An RFC 5322 addr-spec contains `@`, so
  `mailhdr` gives `address = None`.
- **A backslash-escaped parenthesis in a display name, 3 (different rule):**
  `Foo Bar \(something\) <foo@bar.com>`. RFC 5322 permits a quoted-pair only inside a quoted
  string or a comment, so the `(` opens a comment that does not close, and `mailhdr` gives no
  mailbox.
- **Text after an angle-addr, 2 (different rule):** `<a@b.c> x` and `<a@b.com> =?utf-8?q?Doe?=`.
  The role of the trailing text is not defined, and `mailhdr` gives no mailbox.
- **`a@b.c (x), <>, John <a@b.c>>`, 1 (different rule):** `mailhdr` gives 1 address, stalwart 2.

Authentication-Results:
- GMime parses 94 values, and `mailhdr` gives the same method and result pairs for all 94. In
  `mailhdr`, an `i=N` first segment (the ARC-Authentication-Results instance tag) is not a
  result and gives no `recorded_by`, and CFWS around `/`, `.`, and `=` is accepted (RFC 8601
  section 2.2).
- GMime rejects 83 values. `mailhdr` records at least 1 result from 59 of them, each with
  `lenient = true`, except `x; dkim/2147483648=pass`: RFC 8601 permits any digit string as a
  method version, so that value is RFC syntax and GMime rejects it for exceeding a 32-bit
  integer (upstream error).
- 40 of the 94 values that GMime parses are not RFC 8601 syntax, so their results have
  `lenient = true` (for example `header.b=Iww3/TIUS`, where `/` is not permitted in an unquoted
  value).

## Corpus results

7,923 messages: spamassassin 6,047, nazario 1,322, phishing_pot 500, hunny 54. The corpus
license files, the spamassassin `.tar.bz2` archives, and the spamassassin `cmds` files are
excluded. The full analysis (`mailhdr.analyze.analyze`) raised 0 exceptions.

hunny (Hunny Software MIME samples) contains 0 Received, Authentication-Results,
ARC, Received-SPF, and DKIM-Signature headers, so it is absent from the hop and authentication
tables below. Its 54 messages hold 564 headers.

Messages with raw header bytes 0x80..0xFF: spamassassin 47, nazario 11, phishing_pot 179, hunny
16. In 72 of them (47 spamassassin, 9 nazario, 16 hunny) the bytes are not valid UTF-8 (for
example the Latin-1 byte 0xFC for `ü`).

Message-IDs: 0 messages have more than 1 `Message-ID` header; 13 have none (1 spamassassin, 12
nazario).

### Received hops

A parsed hop is one without the `received_unparsed` parse error; mail-parser 4.12.0 and
`mailhdr` give the same parsed-hop counts. `tests/test_corpus.py` asserts the message, Received
header, and parsed-hop counts.

| Corpus | Received headers | Parsed hops | `received_unparsed` | `received_header_defect` | Dates unparsed: mail-parser | Dates unparsed: `mailhdr` |
|---|---|---|---|---|---|---|
| spamassassin | 32,588 | 32,577 | 11 | 11 | 520 | 361 |
| nazario | 3,947 | 3,945 | 2 | 0 | 87 | 0 |
| phishing_pot | 2,117 | 2,117 | 0 | 0 | 2 | 0 |

The 11 spamassassin hops with only `raw` come from 3 header forms: values wrapped in `[...]`,
`;` used as a clause separator, and scanner stamps such as `(qfscan …): date`.

Parse-error codes on hops whose date parsed, and on from clauses:

| Code | spamassassin | nazario | phishing_pot |
|---|---|---|---|
| `received_date_no_zone` | 10 | 0 | 0 |
| `received_date_invalid_zone` | 6 | 0 | 0 |
| `received_date_unknown_zone` | 17 | 1 | 0 |
| `received_date_nonstandard` | 99 | 88 | 2 |
| `received_date_weekday_mismatch` | 41 | 0 | 0 |
| `received_from_ip_nonstandard` | 5,004 | 24 | 0 |

- No zone: the 10 spamassassin dates are `MM/DD/YYYY HH:MM:SS`.
- Invalid zone: a 3-digit offset (`-400`, 4; `+100`, 2), which can mean −04:00 or −00:40.
  `email.utils` reads it as minutes; `mailhdr` records no offset.
- Unknown zone: `CEST` (11 spamassassin, 1 nazario) and `BST` (6), which RFC 5322 does not
  define (`BST` is used for British Summer Time and Bangladesh Standard Time). mail-parser's
  `date_utc` gives these dates as UTC; `mailhdr` records no offset.
- Read with a stated offset and flagged `received_date_nonstandard`: 34 spamassassin offsets
  written with a colon (`-08:00`) and 2 12-hour times (`9:41:41 AM +0200`); the ISO and
  `MM/DD/YYYY` forms; and fractional seconds (9 nazario).
- Weekday mismatch: all 41 are `Thu, 22 Aug 0102 23:36:23 -0300`-style dates whose year field
  is `0102`. The weekday matches 2002, and the date as written is the year 102, so the date
  contradicts itself; the delay to and from these hops is `null`.
- IP in a non-RFC position: the 3 most frequent forms (4,824 spamassassin hops) are fetchmail
  headers (`from phobos [127.0.0.1] by localhost with IMAP`), whose address literal is outside
  the TCP-info comment; the next are `from host [ip] by` (66 SMTPD32 headers) and
  `(sendmail-bs@127.0.0.1)` (55).

TLS (`hops[].tls`):

| Corpus | `true` (stated) | `false` (stated `TLS-CIPHER: <none>`) | `null` (not stated) |
|---|---|---|---|
| spamassassin | 407 | 1 | 32,180 |
| nazario | 554 | 1 | 3,392 |
| phishing_pot | 1,585 | 0 | 532 |

rDNS recorded as `unknown` (Postfix and qmail: the reverse lookup found no name): spamassassin
822, nazario 511.

### Recorded authentication results

spamassassin (2002–2003 mail) contains none of these headers.

| Corpus | Authentication-Results | ARC-Authentication-Results | ARC-Seal | Received-SPF | DKIM-Signature |
|---|---|---|---|---|---|
| nazario | 883 headers, 2,731 results | 938 headers, 2,976 results | 938 headers, 938 results | 90 headers, 90 results | 753 |
| phishing_pot | 500 headers, 1,759 results | 66 headers, 191 results | 66 headers, 66 results | 504 headers, 504 results | 69 |

Results with `lenient = true` (the value is not RFC 8601 section 2.2 syntax):

| Corpus | Authentication-Results | ARC-Authentication-Results |
|---|---|---|
| nazario | 0 of 2,731 | 226 of 2,976 |
| phishing_pot | 1,759 of 1,759 | 130 of 191 |

- The 500 phishing_pot Authentication-Results values are Exchange Online values. 440 contain
  `action=none`, which is neither a `reason` nor a `ptype.property` pair (183 of the 440 also end
  with `;`), and 60 are RFC 2047 encoded words. The lenient ARC-Authentication-Results values in
  both corpora (53 nazario and 33 phishing_pot headers from `mx.microsoft.com`) also contain
  `action=none`; 1 nazario value ends with `;`.
- **RFC 2047-encoded values:** the 60 encoded phishing_pot values consist entirely of
  `=?utf-8?B?...?=` encoded words. Parsed without decoding, they produce invalid method names
  such as `yng`. `auth.py` decodes them before parsing and keeps the encoded value in
  `AuthResult.raw`.
- **No `recorded_by`:** the header names no recording host in the RFC position:
  - 17 phishing_pot Authentication-Results results (Exchange Online headers with no
    authserv-id);
  - 56 of the 90 nazario and 295 of the 504 phishing_pot Received-SPF results, which have no
    `receiver=` key (their comments, such as `(protection.outlook.com: … does not designate …)`,
    are free text and are not read);
  - every ARC-Seal result (938 nazario, 66 phishing_pot), because a seal states its signing
    domain in `d=` and no authserv-id.
- **Methods:** `spf`, `dkim`, `dmarc`, `arc`, `auth`, `compauth`, `dara` (Exchange Online, 8
  results), and `arc-seal` (the method name of each ARC-Seal result). 0 results carry a method
  version, and 0 have an ambiguous property.
- DKIM signatures: 0 with a duplicated tag, 0 without `h=`, 0 that omit `from` from `h=`.

### Address fields

1 `Address` per mailbox in From, Sender, Reply-To, To, Cc, Bcc, the `Resent-*` address fields,
and Return-Path:

| Corpus | Address objects | `lenient` | Null Return-Path (`<>`) | No mailbox (`address = None`) |
|---|---|---|---|---|
| spamassassin | 31,416 | 123 | 2 | 202 |
| nazario | 4,874 | 46 | 1 | 129 |
| phishing_pot | 2,321 | 169 | 93 | 8 |
| hunny | 110 | 0 | 0 | 0 |

- **Values that strict parsing rejects:** Python 3.12 `email.utils.getaddresses` in strict mode
  returns no mailbox for 230 values that contain `@` (153 phishing_pot, 47 nazario, 30
  spamassassin). The forms are an unquoted display name that contains `@`
  (`security@paypal.com <service@paypal.com>`, nazario), an unquoted `@` in the local part
  (`bounces+41288604-6786-phishing@pot=hotmail.com@em1509...`, a phishing_pot Return-Path), and
  `;` used as a list separator. The fallback parser in `addresses.py` reads 226 of the 230
  values.
- **Entries that are not an addr-spec:** for 69 values, strict mode returns an entry that is
  not an RFC 5322 addr-spec, and `mailhdr` passes the value to the fallback parser:
  - 28 values with an entry without `@` (16 nazario, 7 spamassassin, 5 phishing_pot): a
    Return-Path with only a local part (`MAILER-DAEMON`, 10 nazario values), a display name only
    (`Deal Shopper`, `<You>`), and an unquoted comma in a display name
    (`Healthcare, Inc  MedSupp Plans <no-reply@…>`, where strict mode returns the entry
    `Healthcare` and the mailbox). For the comma form the fallback records the mailbox and no
    display name, because the dropped `Healthcare` may be part of it.
  - 41 spamassassin addresses that contain `@` and are not valid syntax: 28 with a space in the
    local part (`<Undisclosed Recipients@netnoteinc.com>`), 4 with a leading, trailing, or
    doubled `.`, 7 with a quoted string followed by more atoms (`"woie"q_ewo6443@hotmail.com`),
    1 with an empty local part, and 1 with a trailing `.` in the domain. Each is recorded as
    written with `lenient = True`.
- The fallback parser produces the 338 `Address` objects with `lenient = True`.
- **Values with no mailbox:** 339. 4 contain `@`: 2 spamassassin Sender values with a numeric
  domain literal (`x@[1086695621] [ufa]`), and 2 nazario Reply-To values with text after the
  angle-addr (`cPanel on monkey.org <reply-to@dalyph.com> jose@monkey.org`). The other 335 are
  empty or contain no `@` (for example `undisclosed-recipients:;` and `MAILER-DAEMON`). `raw`
  keeps every value.

### Artifacts

Counts after per-message deduplication (email addresses compare their local part exactly and
their domain case-insensitively):

| Corpus | ip | ip with `free_text` | email | hostname | url | mailer |
|---|---|---|---|---|---|---|
| spamassassin | 21,408 | 247 | 44,038 | 60,852 | 5,556 | 3,148 |
| nazario | 3,564 | 312 | 4,612 | 8,361 | 384 | 241 |
| phishing_pot | 3,115 | 1,038 | 1,626 | 5,515 | 61 | 100 |
| hunny | 0 | 0 | 126 | 74 | 0 | 50 |

- Occurrences of an email address whose local part differs only in case from an earlier one in
  the same message (`ilug@linux.ie`, then `Ilug@Linux.Ie`): 137 spamassassin, 15 nazario, 296
  phishing_pot. Each such local part is a separate artifact.
- 2 spamassassin IP artifacts are taken from a version string (`Version 2.0.0.6`); both have
  `free_text = true`.
- No hostname is read from a Received-SPF comment (for example `google.com` in
  `(google.com: domain of … designates …)`), which is free text.

IP classes (hunny has 0 IP addresses):

| Corpus | global | private | loopback | link-local | reserved | documentation |
|---|---|---|---|---|---|---|
| spamassassin | 14,606 | 1,734 | 5,049 | 11 | 8 | 0 |
| nazario | 2,247 | 718 | 471 | 29 | 99 | 0 |
| phishing_pot | 2,027 | 502 | 544 | 0 | 42 | 0 |

### Output formats

`mailhdr -f text` and `mailhdr -f jsonl` over each corpus:

| Corpus | Messages | Exit code | stderr lines | Valid JSON Lines lines | Text sections |
|---|---|---|---|---|---|
| spamassassin | 6,047 | 0 | 0 | 6,047 | 6,047 |
| nazario | 1,322 | 0 | 0 | 1,322 | 1,322 |
| phishing_pot | 500 | 0 | 0 | 500 | 500 |
| hunny | 54 | 0 | 0 | 54 | 54 |

- The text output contains 0 ESC (0x1B) bytes.
- Raw header bytes 0x80..0xFF are kept as lone surrogates in every `Report`, and JSON Lines
  writes each as a `\udcNN` escape. The text output decodes valid UTF-8 sequences and writes
  each invalid byte as `\xNN`: 240 such escapes in the spamassassin output, 4 in nazario, and 38
  in hunny (the report prints the Date and Subject header text, which holds most of these
  bytes).
- The text output has 0 lines longer than 100 columns.
