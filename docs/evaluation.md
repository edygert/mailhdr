# Phase 0 evaluation: mail-parser and decode-spam-headers

Date: 2026-11-27.

Test conditions:
- Every run executed under `unshare -rn`: a new user namespace plus a new network namespace that
  contains only a downed loopback interface, so no network access is possible.
- Python was invoked with `-I`.
- Each tool was installed in its own scratch venv.
- Python: 3.10.17. `uv venv -p 3.10` selected this uv-managed interpreter, not the pyenv 3.10.13.

## Decision

**Base library: `mail-parser==4.12.0`** (Apache-2.0, 0 runtime dependencies).

- **mail-parser.** It parsed 8 of 8 synthetic fixtures with hop count equal to the Received header
  count, which meets the Phase 0 exit criterion of at least 7 of 8. It also raised 0 exceptions on
  7,944 corpus messages.
- **decode-spam-headers.** It is rejected as a dependency, for three reasons:
  - Its Received-flow test crashed on 6 of 8 fixtures.
  - It attempted network access even with `-R`.
  - It needs 6 direct dependencies, which install 14 packages in total.

  No code or tables are ported from it.

## Tool facts (verified by installation)

| | mail-parser | decode-spam-headers |
|---|---|---|
| Version | 4.12.0 (PyPI) | git `7a3b958` (2025-04-17), no releases |
| License | Apache-2.0 | MIT |
| Runtime deps | 0 (`extract-msg` only in the optional `outlook` extra) | 6 direct (`python-dateutil tldextract packaging dnspython requests colorama`); 14 packages installed in total |
| Size | 5,813 lines across 12 modules | 6,931 lines in 1 script |
| Network imports | 0 (`socket`, `urllib`, `http`, `dns`, `requests`, `ssl`, `smtplib`, `asyncio`); `subprocess` is used only to run `msgconvert` | `requests`, `dns.resolver`, `socket`; `tldextract` fetches the Public Suffix List over HTTPS |

## mail-parser: API facts for Phases 1–2

- **Entry point:** `mailparser.parse_from_bytes(raw)`. A message with only headers parses
  correctly.
- **Hop list:** `m.received` is a list of dicts in **origin-first** order, with `hop` = 1 for the
  oldest hop.
- **Hop keys:** `from`, `by`, `via`, `with`, `id`, `for`, `date`, `date_utc`, `hop`, `delay`.
  - `date_utc` is an ISO 8601 string, or `None` when the date did not parse.
  - `delay` is `int 0` on hop 1 and a float number of seconds after that.
- **Constraint: `delay` is unreliable.** It is `0` when either adjacent timestamp is missing, so
  `0` is ambiguous. `hops.py` must recompute delays from parsed timestamps and treat a missing
  timestamp as `None`.
- **Constraint: unparsed hops.** A hop that fails lexical parsing is returned as `{"raw", "hop",
  "delay"}` with no other keys. It is not dropped, so hop count stays equal to header count.
  - In 2 Nazario messages (`phishing-2025#12` and `#29`, 0-based; the `mailhdr` loader's 1-based source IDs are `#13` and `#30`), the raw value is a bare person name, and
    `received_header_defects` contains no entry for it.
  - `hops.py` must therefore flag every hop that has only those 3 keys, independently of the
    defect list.
- **`m.received_raw`:** a list of the raw header values in **file order (top first)**. It does not
  include the `Received:` name. Folding whitespace (`\n\t`) is kept.
- **`m.received_header_defects`:** a list of dicts with keys `reason` (e.g. `unclosed-comment`),
  `recovered`, `raw`, `header`, and `occurrence`.
  - `m.defects` gives text entries such as `ReceivedHeaderDefect: received[1]: unclosed-comment`.
  - The index `received[N]` is 0-based in **file order**, so hop number = `len(received) - N`.
- **Field values keep folding and comments.** Examples:
  - O365 `date` values contain `"\n "`.
  - Gmail's `for` value is `<alice@example.net> (version=TLS1_3 cipher=… bits=256/256)`.
  - Postfix's `from` value contains the `(using TLSv1.3 with cipher …)` comment.

  `hops.py` must unfold values, then separate comments from values with `_tokens.py`.
- **qmail:** `(qmail N invoked …)` produces a hop that has only `date`. That is correct, and the
  hop has no from/by clause.
- **Logging noise:** logger `mailparser.core` emits `WARNING Email content '<subtype>' not handled`
  for 1 line per unhandled MIME part, through `logging.lastResort` to stderr. The CLI must call
  `logging.getLogger("mailparser").setLevel(logging.ERROR)`.
- **Dates mail-parser does not parse:** 607 hop dates across the SpamAssassin and Nazario corpora.
  - `email.utils.parsedate_to_datetime` accepts 159 of the 607. `hops.py` uses it as a fallback.
  - The most frequent unparsed forms are `YYYY-MM-DD HH:MM:SS.nnnnnnnnn +ZZZZ UTC` (77; needs a
    custom regex because `datetime.fromisoformat` on 3.10 rejects it) and `MM/DD/YYYY HH:MM:SS`
    (55).
  - Spamware forms such as `Jul, DD YYYY H:MM:SS AM -ZZZZ` (at least 116 among the 12 most frequent forms) stay unparsed
    and are recorded as the hop parse error `received_date_unparsed`.

## Synthetic fixtures (`tests/fixtures/*.eml`): mail-parser 4.12.0

| Fixture | Received headers | Hops returned | Parsed hops | Received defects | Notes |
|---|---|---|---|---|---|
| gmail.eml | 3 | 3 | 3 | 0 | TLS comment lands in the `for` value; the `X-Received` header is ignored (correct) |
| o365_exchange.eml | 4 | 4 | 4 | 0 | `with` = `Microsoft SMTP Server (version=…, cipher=…)`; `via` = `Frontend Transport`; `date` keeps folding |
| postfix.eml | 3 | 3 | 3 | 0 | TLS comment lands in the `from` value; private hop 10.20.30.40 preserved |
| sendmail.eml | 3 | 3 | 3 | 0 | `(may be forged)` kept in the `from` value; the `(from user@localhost)` hop has no `from` key |
| qmail.eml | 4 | 4 | 4 | 0 | 2 qmail-invoked hops have only `date` |
| spoofed.eml | 3 | 3 | 3 | 0 | delays −5100.0 s and −300.0 s (timestamp reversal present) |
| malformed_received.eml | 3 | 3 | 2 | 1 (`unclosed-comment`) | hop 2 is raw only; hop 1 `date_utc` = None; DateHeaderDefect recorded |
| ipv6_hops.eml | 3 | 3 | 3 | 0 | `[IPv6:…]` and bare `[2001:db8:…]` forms both kept in `from` |

Exit criterion: no hops lost on 8 of 8 fixtures (required: at least 7). **Met.**

## Corpus results (`$MAILHDR_CORPUS_DIR=~/mail-corpora`): mail-parser 4.12.0, 13.5 s total

Parse rate = parsed hops / Received headers. A parsed hop has at least 1 key besides
`raw`/`hop`/`delay`.

| Corpus | Messages | Exceptions | Received headers | Parsed hops | Raw-only hops | Received defects | Hop dates unparsed | Parse rate |
|---|---|---|---|---|---|---|---|---|
| spamassassin | 6,047 | 0 | 32,588 | 32,577 | 11 | 11 | 520 | 0.9997 |
| nazario | 1,322 | 0 | 3,947 | 3,945 | 2 | 0 | 87 | 0.9995 |
| phishing_pot | 500 | 0 | 2,117 | 2,117 | 0 | 0 | 2 | 1.0000 |

These parse rates are the baseline for the Phase 6 corpus test.

### Authentication headers (Phase 3, `mailhdr.auth`)

Counts are headers in the corpus and `AuthResult` objects produced from them. SpamAssassin
(2002–2003) contains none of these headers. The run raised 0 exceptions on 7,869 messages.

| Corpus | Authentication-Results | ARC-Authentication-Results | ARC-Seal | Received-SPF | DKIM-Signature |
|---|---|---|---|---|---|
| nazario | 883 headers, 2,731 results | 938 headers, 2,976 results | 938 | 90 | 753 |
| phishing_pot | 500 headers, 1,759 results | 66 headers, 191 results | 66 | 504 | 69 |

- **RFC 2047-encoded values:** 60 of the 500 phishing_pot Authentication-Results values consist
  entirely of `=?utf-8?B?...?=` encoded words, which RFC 8601 does not permit. Parsed without
  decoding, they produced invalid method names such as `yng`. `auth.py` decodes them before
  parsing and keeps the encoded value in `AuthResult.raw`.
- **No `recorded_by`:** 25 results. In each, the header names no recording host:
  - 17 phishing_pot Authentication-Results results come from Exchange Online headers without an
    authserv-id.
  - 8 nazario Received-SPF results have neither a `receiver=` key nor a `host:` comment prefix
    (`pass (domain of paypal.com designates ...)`).
- **ARC-Seal `recorded_by`:** 3 nazario messages carry an ARC-Authentication-Results header with an
  authserv-id and no method results (`i=1; c15o223v.mwprem.net`). The ARC-Seal lookup therefore
  reads the authserv-id from each ARC-Authentication-Results header, not from the parsed results.
- **Methods seen:** `dkim`, `spf`, `dmarc`, `arc`, `auth`, `compauth`, and `dara` (Exchange
  Online, 8 results). 0 DKIM signatures omit `from` from `h=`.

### Address fields and IOCs (Phase 4, `mailhdr.analyze`)

Full parse (`analyze()`: hops, auth, `addresses.py`, `iocs.py`) over the 3 corpora: 7,869
messages, 0 exceptions. The corpus `LICENSE`/`LICENSE.txt` files are excluded.

Address objects (1 per mailbox in From, Sender, Reply-To, To, Cc, Bcc, `Resent-*`, Return-Path):

| Corpus | Address objects | `lenient` | Null Return-Path (`<>`) | No mailbox (`address = None`) |
|---|---|---|---|---|
| spamassassin | 31,416 | 82 | 2 | 196 |
| nazario | 4,875 | 45 | 1 | 119 |
| phishing_pot | 2,325 | 165 | 93 | 7 |

- **Strict-mode rejections:** before the lenient fallback was added, Python 3.12 strict
  `getaddresses` returned no mailbox for 230 values that contain `@` (153 phishing_pot, 47
  nazario, 30 spamassassin). Forms: an unquoted display name containing `@`
  (`security@paypal.com <service@paypal.com>`, nazario), an unquoted `@` in the local part
  (`bounces+41288604-6786-phishing@pot=hotmail.com@em1509...`, phishing_pot Return-Path), and
  `;` as a list separator. The fallback (documented in `addresses.py`) reads 226 of the 230 and
  marks the results `lenient`.
- **Values still without a mailbox:** 322. 4 contain `@`: 2 spamassassin Sender values with a
  numeric domain literal (`x@[1086695621] [ufa]`), and 2 nazario Reply-To values with text after
  the angle-addr (`cPanel on monkey.org <reply-to@dalyph.com> jose@monkey.org`). The others are
  empty values or contain no `@` (for example `undisclosed-recipients:;`). `raw` keeps every value.

IOCs after per-message deduplication:

| Corpus | ip | email | hostname | url | mailer |
|---|---|---|---|---|---|
| spamassassin | 21,399 | 43,734 | 60,852 | 5,556 | 3,148 |
| nazario | 3,562 | 4,594 | 8,369 | 384 | 241 |
| phishing_pot | 3,115 | 1,334 | 5,810 | 61 | 100 |

IP classes (global / private / loopback / link-local / reserved): spamassassin
14,598 / 1,733 / 5,049 / 11 / 8; nazario 2,245 / 718 / 471 / 29 / 99; phishing_pot
2,027 / 502 / 544 / 0 / 42. 0 documentation-range addresses occur in the corpora.

### Output formats (Phase 5, `mailhdr.output`)

`uv run mailhdr -f text` and `uv run mailhdr -f jsonl` over the 7,869 corpus messages
(corpus `LICENSE`/`LICENSE.txt` files, the spamassassin `.tar.bz2` archives, and the
spamassassin `cmds` files excluded):

| Corpus | Messages | Exit code | stderr lines | Valid jsonl lines | Text sections |
|---|---|---|---|---|---|
| spamassassin | 6,047 | 0 | 0 | 6,047 | 6,047 |
| nazario | 1,322 | 0 | 0 | 1,322 | 1,322 |
| phishing_pot | 500 | 0 | 0 | 500 | 500 |

- 0 ESC (0x1B) bytes in the text output.
- 0 `Report` objects contain a lone surrogate (a header byte 0x80..0xFF that `compat32` decodes
  with `surrogateescape`), so the conversion of such bytes in `mailhdr.output` is exercised only
  by the synthetic test in `tests/test_output.py`.

### Corpus tests (Phase 6, `tests/test_corpus.py`)

`MAILHDR_CORPUS_DIR=~/mail-corpora uv run pytest -m corpus`: 3 passed in 13.02 s, 0 unhandled
exceptions. Parse rate = `Hop` objects without the `received_unparsed` parse error / `Received`
headers. The `mailhdr` counts equal the mail-parser 4.12.0 counts in the corpus results table
above:

| Corpus | Messages | Received headers | Parsed hops | Parse rate | Baseline |
|---|---|---|---|---|---|
| spamassassin | 6,047 | 32,588 | 32,577 | 0.9997 | 0.9997 |
| nazario | 1,322 | 3,947 | 3,945 | 0.9995 | 0.9995 |
| phishing_pot | 500 | 2,117 | 2,117 | 1.0000 | 1.0000 |

The test rounds the measured rate to 4 decimal places before comparing it with the baseline,
because the baselines are recorded to 4 places (spamassassin 32,577 / 32,588 = 0.99966).

The raw-only hops in SpamAssassin come from 3 causes:
- headers wrapped in `[...]`,
- `;` used as a clause separator,
- scanner stamps such as `(qfscan …): date`.

Corpus download sizes, measured with `du -sb`:
- spamassassin: 40,421,796 bytes, archives plus extracted files.
- nazario: 38,317,992 bytes.
- phishing_pot: 21,002,545 bytes for 500 files. Its mean file size is 42,005 bytes, compared with
  the 122,529 bytes that the plan's size estimate assumed.

## decode-spam-headers (`-R -N -f json`, offline)

| Fixture | Received-flow test | Tests reported |
|---|---|---|
| gmail | crashed: `Invalid version: '4XyZ1234AbC'` | 7 |
| ipv6_hops | crashed: `Invalid version: '4Ww6Vv5Uu4'` | 5 |
| malformed_received | crashed: `Unknown string format: Someday, 99 Smarch …` | 5 |
| o365_exchange | ok | 11 |
| postfix | crashed: `Invalid version: '4Ab3Cd5Ef6'` | 8 |
| qmail | ok | 7 |
| sendmail | crashed: `Invalid version: '5ACFa0Zz001100'` | 6 |
| spoofed | crashed: `Invalid version: 'CCC333'` | 9 |

- **Cause of the `Invalid version` crashes:** the script passes the SMTP queue-ID token to
  `packaging.version.Version`. That raises `InvalidVersion` for non-PEP 440 strings in current
  `packaging` releases.
- **Network access:** with `-R` (`--dont-resolve`), `tldextract` still attempted 2 HTTPS fetches
  of the Public Suffix List (`publicsuffix.org`, `raw.githubusercontent.com`). It fell back to its
  bundled snapshot when name resolution failed.
- **False IOC:** its IPv4 extraction reported `026.11.10.08`, a substring of the Gmail SMTP id
  `…2026.11.10.08.15.41`.
