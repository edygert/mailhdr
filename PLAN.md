# Plan: `mailhdr`, an offline email header analyzer (Python ≥3.12, uv, built on mail-parser)

## Context
The goal is a general-purpose forensics CLI that parses and analyzes SMTP/RFC 5322 headers from
`.eml` and mbox files. Messages carved from pcaps (Wireshark IMF export, NetworkMiner, tcpflow) and
`.msg` files converted to `.eml` are produced by other tools and fed to this one as `.eml`.

The working directory is empty, so this is a new project.

User requirements:
- **Minimal dependencies, not zero.** Reuse existing open-source code where it fits. Rewriting
  everything from scratch is not a requirement.
- Inputs: `.eml` / raw header text, and mbox.
- Analyses:
  - Received-chain hop timeline.
  - SPF/DKIM/DMARC as recorded in the headers.
  - Address header fields (From, Sender, Reply-To, Return-Path, and the other RFC 5322 address
    fields), parsed and saved.
  - IOC extraction.
- **Parsing only; no anomaly detection** (scope change, 2026-11-27). The tool parses the headers
  and saves the data fields. It contains no anomaly rules, Findings, severities, scores, or
  heuristic judgments (such as hop trust or registrable-domain guessing). Determining anomalies
  from the saved fields is left to a separate program. The removed "spoofing and anomaly checks"
  requirement is replaced by the address-field parsing above.
- Outputs: terminal report and JSON Lines. (Scope change, 2026-11-27, Phase 5: CSV output and
  the JSON array format were removed.)
- **Offline only.** No DNS, HTTP, or socket traffic. No enrichment.
- No trust-boundary config, and no hop trust judgment.
- Packaged with `uv init --package`.
- **Execution model:** phases are implemented one at a time, and context is cleared between phases.
  Each phase below is self-contained: it lists the files to read first, the tasks, and the exit
  criteria. Progress is tracked in `PLAN.md` at the project root (created in Phase 0) by checking
  boxes. Each phase starts by reading `PLAN.md` and `docs/evaluation.md`.

Environment: Python 3.12.12 (uv-managed), uv 0.7.3. `requires-python = ">=3.12"`; 3.12 APIs
(`StrEnum`, `type` aliases, `tomllib`) may be used. Project location: `~/ai/mailhdr` (moved from
the ChromeOS shared folder, which refuses symlink creation and so cannot hold `.venv`).
Dependencies are pinned to the latest stable release on PyPI as checked on 2026-11-27:
`mail-parser==4.12.0` (uploaded 2026-11-26) and `pytest==9.2.0` (uploaded 2026-10-27).

## Existing tools: findings from a read-only source review, not yet tested by running them

**SpamScope/mail-parser** is the chosen base library.
- License: Apache-2.0.
- Version: 4.12.0. The release date was not verified.
- Python: `requires-python >=3.9`.
- **Runtime dependencies: 0.** The optional extra `outlook = extract-msg` is not needed.
- Parsing: `email.message_from_bytes` with `compat32` and `raw_items()`, so raw header values are
  preserved.
- Received parsing: a lexical splitter (`received.py:split_received`) that handles comments, quotes,
  and domain literals, with keywords `from|by|via|with|id|for|envelope-from|envelope-sender`.
  - Per-hop fields: `from by via with id for date date_utc delay hop`. The `delay` value is the
    float seconds between adjacent hops.
  - Parse failures are recorded as `received_header_defects` (with `reason`, `raw`, `recovered`),
    not dropped.
- Network: no `socket`/`dns`/`urllib`/`requests`/`http` imports were found in `core.py`, `utils.py`,
  `received.py`, or `__main__.py`. `subprocess` is used only for `msgconvert`. Not read:
  `dates.py`, `addresses.py`, `serialization.py`.
- Gaps (this project fills them):
  - no mbox support,
  - no From-clause split into HELO / rDNS / IP,
  - no Authentication-Results / DKIM tag parsing,
  - no IOC list,
  - no CSV output (not filled: CSV output was removed from scope in Phase 5).
- Constraint: the decoded header view applies NFC normalization with `errors="ignore"`, which can
  drop bytes. Evidence fields must use the `_raw` / `raw` values.

**mgeeky/decode-spam-headers** was evaluated in Phase 0 and is not used: not a dependency, and no
code or tables are ported from it (vendor header decoding was removed from scope on 2026-11-27).
- License: MIT.
- Structure: a single 274 KB script with 1 class and about 100 `test*` methods. No tests, no
  packaging.
- Runtime dependencies: 6 (`python-dateutil tldextract packaging dnspython requests colorama`).
- Network calls: DNS lookups, and HTTP requests to `login.microsoftonline.com`. The `-R` flag may
  not reach the analysis class.
- Bugs found in the code that was read, including a NameError in `testSubjecThreadTopic`.

## Test corpora (real data; never committed; stored outside the project)
- Corpus root: `$MAILHDR_CORPUS_DIR` (default `~/mail-corpora/`, outside the repo). Each corpus goes
  in its own subdirectory. The data is untrusted (PII, live malware, phishing URLs). It is read only
  through the parser, invoked with `python -I`, and never opened in a mail client or browser.
- Recommended corpora. Sizes come from the server directory listings and the GitHub API, as
  checked on 2026-11-27:

  | Subdir | Files to fetch | Download size | License | Purpose |
  |---|---|---|---|---|
  | `spamassassin/` | 5 `20030228_*.tar.bz2` archives from spamassassin.apache.org/old/publiccorpus | 6.6 MB compressed (bzip2); uncompressed size not measured | Apache SpamAssassin corpus terms | Legacy (2002–2003) MTA Received formats |
  | `nazario/` | `phishing-2024` (15M), `phishing-2025` (18M), `20051114.mbox` (3.9M) from monkey.org/~jose/phishing | 36.9 MB | CC BY 4.0 | mbox loader; modern phishing auth headers; address headers |
  | `phishing_pot/` | the 500 most recent `.eml` files from `email/`, via the GitHub tree API or a sparse checkout | 61.3 MB, estimated from the 122,529-byte mean file size. The full set is 12,864 files and 1,576,217,980 bytes. | CC BY-NC 4.0 | Modern Authentication-Results, ARC, and O365 headers |

- Excluded:
  - `lore/` (legitimate lore.kernel.org messages): it was proposed as a false-positive baseline
    for anomaly rules, which were removed from scope on 2026-11-27. It was not fetched.
  - TREC 2007: the download URL returns HTTP 404, and a usage agreement is required.
  - Enron: its Received headers were removed.
- Malformed-header regression fixtures: copy selected files from mail-parser `tests/mails`
  (Apache-2.0) and CPython `Lib/test/test_email/data` (PSF) into `tests/fixtures/thirdparty/`, with
  an `ATTRIBUTION.md`.
- Corpus tests are marked `@pytest.mark.corpus` and skipped unless `MAILHDR_CORPUS_DIR` is set.
  Each corpus test asserts 0 unhandled exceptions and records the Received parse rate:
  parsed hops / total Received headers.

## Target layout
```
PLAN.md                    # copy of this plan; phase checkboxes are the source of truth for progress
LICENSE                    # MIT
README.md                  # summary, license, test data sources; install and usage added in Phase 6
pyproject.toml             # deps: mail-parser (pinned in Phase 0); dev: pytest
.python-version            # 3.12
docs/evaluation.md         # Phase 0 results; corpus results of Phases 3 to 6
src/mailhdr/
  __init__.py  cli.py  loader.py  model.py
  hops.py                  # adapter: mail-parser receiveds -> Hop; From-clause split; TLS flag; UTC dates
  auth.py  addresses.py  iocs.py  analyze.py  _tokens.py
  output/__init__.py  output/text.py  output/json_out.py
tests/fixtures/*.eml  tests/fixtures/sample.mbox  tests/test_*.py
```

---

## Phase 0: Hands-on evaluation and fixtures
Read first: this file.
- [x] Copy this plan into `PLAN.md` at the project root.
- [x] Write the synthetic fixtures in `tests/fixtures/`. Each fixture is a header block plus a
      1-line body, with RFC 5737/3849 documentation IPs and `example.*` domains only:
      `gmail.eml`, `o365_exchange.eml`, `postfix.eml`, `sendmail.eml`, `qmail.eml`,
      `spoofed.eml` (From/Return-Path/Reply-To mismatch, `dmarc=fail`, reversed timestamps),
      `malformed_received.eml` (an unbalanced parenthesis and an unparseable date), and
      `ipv6_hops.eml` (`[IPv6:2001:db8::1]` forms).
  - Correction recorded in Phase 4: the fixtures as written do not use documentation IPs and
    `example.*` domains only. `gmail.eml` names `mx.google.com` and `google.com` and has 2
    `2002::/16` addresses, `o365_exchange.eml` has 3 `2603:10b6::/32` addresses, and internal
    hops use RFC 1918 and loopback addresses. The README fixture table states this.
- [x] Generate `tests/fixtures/sample.mbox` from those `.eml` files with stdlib `mailbox.mbox`.
- [x] Ask the user to approve the downloads. Then fetch the `spamassassin/`, `nazario/`, and
      `phishing_pot/` files listed in "Test corpora" (104.8 MB total) into `$MAILHDR_CORPUS_DIR`.
- [x] Copy the third-party malformed-header fixtures into `tests/fixtures/thirdparty/` with
      `ATTRIBUTION.md`.
- [x] In a scratch venv (`uv venv` in the scratchpad), install `mail-parser`. Run it with `-j`
      and `-c` on every fixture, and record the actual hop key names, the `delay` and `date_utc`
      types, and the defect output.
- [x] Offline check: run mail-parser on all fixtures under `unshare -rn` (no network namespace).
      Also grep the installed package for `socket|urllib|http|dns|requests`. Expected: 0 matches.
- [x] Clone decode-spam-headers into a scratch directory. Run it with `-R -f json` on the fixtures
      under `unshare -rn`, and record which tests fail without network access and what JSON it
      produces.
- [x] Run mail-parser over every corpus message. Record the unhandled exception count, the count
      of `received_header_defects`, and the Received parse rate for each corpus.
- [x] Write `docs/evaluation.md`. Contents:
  - license, version, and dependencies of each tool,
  - fixture-by-fixture results (hop count parsed, field values, failures),
  - offline-check result,
  - the decision, with the exact pinned mail-parser version (`mail-parser==X.Y.Z`).
- **Status: complete (2026-11-27).** mail-parser parsed 8 of 8 fixtures with no lost hops; decision `mail-parser==4.12.0`. Results in `docs/evaluation.md`.
- **Exit criteria:** `docs/evaluation.md` exists and confirms that mail-parser parses at least 7
  of the 8 fixtures without loss of hops. If it does not, stop and report to the user before
  Phase 1.

## Phase 1: Scaffold, model, loader
Read first: `PLAN.md`, `docs/evaluation.md`.
- [x] `uv init --package --name mailhdr .`, `uv python pin 3.12`,
      `uv add mail-parser==4.12.0`, `uv add --dev pytest==9.2.0`.
- [x] `model.py` dataclasses:
  - `Hop(index, raw, from_helo, from_rdns, from_ip, by_host, with_proto, tls, id, for_addr,
    timestamp, timestamp_raw, delay_s, parse_errors)`
  - `AuthResult`
  - `DkimSig`
  - `Finding(severity: info|warn|high, code, message, evidence)` (removed in Phase 4 with the
    anomaly scope change; replaced by `Address`)
  - `Ioc(type, value, source_header, ip_class)`
  - `Report(source, message_id, hops, auth, dkim, findings, iocs, headers_raw)` (`findings`
    replaced by `addresses` in Phase 4)
- [x] `loader.py`: `iter_messages(path) -> Iterator[(source_id, bytes)]`.
  - Read files as bytes.
  - A file whose first line starts with `From ` is split by a custom mbox splitter, not
    `mailbox.mbox`; source ID is `path#N`.
  - Reason for the custom splitter: some mbox writers (CommuniGate Pro, for example) do not escape
    body lines that begin with `From ` as `>From `. `mailbox.mbox` splits on every such line and
    produces bogus messages.
  - Splitter rule: a `From ` line is a separator only when it is at offset 0 or follows an empty
    line, **and** the next line matches an RFC 5322 header field
    (`^[\x21-\x39\x3b-\x7e]+:`).
  - The empty line before a separator, and a final empty line at end of file, are removed from
    the message, as `mailbox.mbox` does.
  - Accept any text after `From ` on the separator line. This includes the CommuniGate form
    `From <>(flags-id) DD-MM-YYYY_HH:MM:SS_`.
  - `--mbox-split=strict|stdlib` (default `strict`).
  - `N` in `path#N` starts at 1.
  - Otherwise the file is a single message; source ID is `path`.
  - `-` reads stdin bytes.
  - Parse each message with `mailparser.parse_from_bytes`.
- [x] `cli.py` skeleton (argparse), with the console script `mailhdr = "mailhdr.cli:main"`.
      Call `logging.getLogger("mailparser").setLevel(logging.ERROR)` to suppress the
      `Email content '<subtype>' not handled` warnings.
- [x] Tests:
  - the loader yields 1 message per `.eml` and N messages for `sample.mbox`;
  - with the synthetic fixture `unescaped_from.mbox` (2 messages, one with an unescaped
    quoted-printable body line `From first …`), the loader yields 2 messages; `stdlib` mode
    yields 3.
- **Status: complete (2026-11-27).** `uv run pytest`: 34 passed.
  The 3 Nazario mbox files split into the same message counts in `strict` and `stdlib` modes
  (438, 403, 481).
- **Exit criteria:** `uv run pytest` passes; `uv run mailhdr --help` runs.

## Repository setup (between Phases 1 and 2)
- [x] Initialize the local git repository and commit Phases 0 and 1. Real mail data is excluded by
      `.gitignore` rules for root-level `.mbox`, `.eml`, and `.msg` files and `mail-corpora/`.
- [x] Add the MIT `LICENSE`. Declare `license = "MIT"` and `license-files = ["LICENSE"]` in
      `pyproject.toml` (PEP 639). The built wheel carries `License-Expression: MIT` and the
      `LICENSE` file.
- [x] `README.md`: a project summary, a license section (including the upstream licenses of
      `tests/fixtures/thirdparty/`), and a test data sources section: a table of the committed
      fixtures and a table of the 3 external public corpora (`spamassassin/`, `nazario/`,
      `phishing_pot/`) with source URL, files fetched, size on disk, message count, and license.
- **Status: complete (2026-11-27).**

## Phase 2: Hops
Read first: `PLAN.md`, `docs/evaluation.md` (actual mail-parser hop keys), `src/mailhdr/model.py`.

Scope change (2026-11-27): the timeline Finding rules (`timestamp_reversal`,
`hop_delay_exceeded`, `from_by_mismatch`, `date_header_skew`, and a `received_date_unparsed`
Finding) and `timeline.py` were removed from this project. On the 3 corpora, the first-draft rules
fired on up to 4,769 of 6,047 SpamAssassin messages, and the proposed revisions were fitted to
small samples with no external validation. Phase 2 records parse results only and produces no
Findings.
- [x] `_tokens.py`: a parenthesis-depth-aware `strip_comments()` and `extract_comments()` (shared
      with Phase 3).
- [x] `hops.py`: convert mail-parser `receiveds` entries to `Hop` objects in origin-first order.
  - From the `from` clause, extract three values separately: the HELO name, the rDNS name, and
    the bracketed IP (`[IPv4]`, `[IPv6:…]`). Validate the IP with `ipaddress.ip_address`.
  - `tls = True` when `with` is ESMTPS/ESMTPSA or a cipher/version comment is present.
  - Attach `received_header_defects` to the matching hop's `parse_errors`.
    The defect index `received[N]` is 0-based in file order, so hop = `len(received) - N`.
  - Flag every hop dict whose only keys are `raw`, `hop`, `delay` as `received_unparsed`, even
    when no defect exists. Nazario `phishing-2025#13` and `#30` (1-based source IDs) are examples.
  - Unfold `\n` + whitespace in every field value. Separate comments from the `for`, `from`, and
    `with` values with `_tokens.py` (Gmail puts the TLS comment in `for`; Postfix puts it in
    `from`).
  - Date fallback chain when `date_utc` is None:
    1. `email.utils.parsedate_to_datetime` (accepts 159 of the 607 corpus failures), first as
       is, then with fractional seconds (`HH:MM:SS.mmm`) removed and restored as microseconds
       (added after the corpus run: 9 Nazario dates have this form),
    2. a regex for `YYYY-MM-DD HH:MM:SS[.fraction] +ZZZZ [UTC]`,
    3. a regex for `MM/DD/YYYY HH:MM:SS`, treated as having no zone;
    4. anything else is recorded as the parse error `received_date_unparsed` on the hop.
  - Convert every timezone-aware timestamp to UTC; `timestamp_raw` keeps the original date text,
    including its offset. A date with no zone stays naive and gets the parse error
    `received_date_no_zone`.
  - Recompute `delay_s` from parsed timestamps; `None` when either timestamp is missing or naive.
    Do not use mail-parser's `delay`, which is 0 when a timestamp is missing.
- [x] Tests: one test per fixture asserting the hop count and the from_ip of each hop.
- **Status: complete (2026-11-27).** `uv run pytest`: 87 passed (also under `unshare -rn`).
  Corpus run over spamassassin, nazario, and phishing_pot: 0 exceptions; hop count equals
  Received header count; unparsed hop dates fell from mail-parser's 607 to 361, all in
  spamassassin (spamware forms such as `Aug, 31 2002 5:21:52 PM +0400`), and 46 spamassassin
  dates have no zone.
- **Exit criteria:** `uv run pytest` passes.

## Phase 3: Authentication results (recorded only, no verification)
Read first: `PLAN.md`, `src/mailhdr/model.py`, `src/mailhdr/_tokens.py`.
- [x] `auth.py`: parse `Authentication-Results` (RFC 8601): the authserv-id, then
      `method=result`, `reason=`, and `ptype.property=value` entries.
  - A header whose first segment contains `=` has no authserv-id (the Exchange Online form);
    its results get `recorded_by = None`.
  - Added after the corpus run: 60 of the 500 phishing_pot Authentication-Results values are
    entirely RFC 2047 encoded words. They are decoded before parsing, and `AuthResult.raw`
    holds the original encoded value.
- [x] Parse `ARC-Authentication-Results` (strip the `i=N;` prefix), and the `ARC-Seal` `cv=` value
      for each instance. An ARC-Seal's `recorded_by` is the authserv-id of the AAR with the same
      instance number, read from the AAR header, because an AAR such as `i=1; host` has an
      authserv-id and no method results (3 nazario messages).
- [x] Parse `Received-SPF` (RFC 7208 §9.1): the result, `client-ip`, `envelope-from`, `helo`.
      `recorded_by` is the `receiver=` key, else the host name before `:` in the comment.
- [x] Parse `DKIM-Signature`: the tag=value list (`v a c d s t x h bh`). Convert `t=`/`x=` to
      datetimes and set a flag when `From` is absent from `h=`. Do not verify the signature.
- [x] Every result carries the label `recorded_by=<authserv-id>, verified=false`.
- [x] Tests: AR with comments, AR with multiple methods, ARC with 2 instances, DKIM with folded
      `b=`.
- **Status: complete (2026-11-27).** `uv run pytest`: 100 passed (also under `unshare -rn`).
  Corpus run over spamassassin, nazario, and phishing_pot: 0 exceptions. The 3 corpora hold
  1,383 Authentication-Results, 1,004 ARC-Authentication-Results, 1,004 ARC-Seal, 594
  Received-SPF, and 822 DKIM-Signature headers (spamassassin has none). They yield 4,490 AR,
  3,167 AAR, 1,004 ARC-Seal, and 594 Received-SPF results. 25 results have no `recorded_by`
  (8 nazario Received-SPF, 17 phishing_pot Exchange Online Authentication-Results); in each,
  the header names no recording host. Details in `docs/evaluation.md`.
- **Exit criteria:** `uv run pytest` passes.

## Phase 4: Address fields and IOCs
Read first: `PLAN.md`, `src/mailhdr/model.py`, `src/mailhdr/hops.py`, `src/mailhdr/auth.py`.

Scope change (2026-11-27): the anomaly checks first planned for this phase (`anomalies.py`, the
`Finding` and `Severity` model, Finding codes with severities, and the registrable-domain
heuristic) were implemented, then removed from this project. The rules and severities had no
external source, and on the corpora the hop rules fired on most messages (for example
`helo_rdns_mismatch` on 5,000 of 6,047 spamassassin messages). The project parses and saves the
data fields; a separate program determines anomalies. Vendor anti-spam header decoding
(`X-Forefront-Antispam-Report` and similar) was also removed from scope.
- [x] `addresses.py` and `model.Address`: parse From, Sender, Reply-To, To, Cc, Bcc, the
      `Resent-*` address fields, and Return-Path into 1 `Address` per mailbox (header name, raw
      value, RFC 2047-decoded display name, address, local part, domain). Return-Path `<>` gives
      `address = ""`; a value with no parseable mailbox gives `address = None` with `raw` kept.
  - Added after the corpus run: Python 3.12 strict `getaddresses` returned no mailbox for 230
    corpus values that contain `@`, including the unquoted display-name form
    `security@paypal.com <service@paypal.com>` (nazario). A documented lenient fallback reads
    them and sets `Address.lenient = True`.
- [x] `iocs.py`: extract IPv4/IPv6 (validated with `ipaddress`), email addresses, hostnames, and
      URLs from all headers. Read `X-Originating-IP`, `X-Sender-IP`, `X-Mailer`, `User-Agent`, and
      the `X-MS-Exchange-*` client IP headers explicitly. Classify IPs as
      global/private/loopback/link-local/reserved. Deduplicate per message.
  - Added during implementation: `IpClass.DOCUMENTATION` (RFC 5737, RFC 3849, RFC 9637).
    `ipaddress` reports these ranges as `is_private`; the class keeps them distinct from
    RFC 1918 addresses.
  - Hostnames come from structured positions (hop fields, email and URL domains, Message-ID
    right sides, DKIM `d=`, `recorded_by`), not a free-text regex, which matches
    Authentication-Results tokens such as `header.from`.
  - Dedup key is `(type, value)`; the kept IOC has the first source header, and the
    client-address and mailer headers are read before the rest.
- [x] `analyze.py` (added to the target layout): `analyze(source, parsed) -> Report` runs hops,
      auth, addresses, and IOCs, for Phases 5 and 6. `Report.findings` is replaced by
      `Report.addresses`.
- [x] Tests: address parsing (multiple mailboxes, groups, encoded display names, null
      Return-Path, lenient fallback), IP classification, IOC extraction, and an IOC dedup test.
- **Status: complete (2026-11-27).** `uv run pytest`: 125 passed (also under `unshare -rn`).
  Corpus run over spamassassin, nazario, and phishing_pot (7,869 messages): 0 exceptions;
  38,616 `Address` objects, of which 292 are `lenient`, 96 are a null Return-Path, and 322 have
  no mailbox (4 of those 322 values contain `@`). Details in `docs/evaluation.md`.
- **Exit criteria:** `uv run pytest` passes; `spoofed.eml` yields its Return-Path, From (display
  name `security@example.com`, address `alerts@example.biz`), Reply-To, and To addresses, and
  its recorded `dmarc=fail` result.

## Phase 5: Output and CLI
Read first: `PLAN.md`, `src/mailhdr/model.py`, `src/mailhdr/cli.py`.

Scope change (2026-11-27, during this phase): the CSV writer (`output/csv_out.py`, the 14-column
hop CSV, and `--csv-iocs PATH`) and the JSON array format (`-f json`) were implemented, then
removed at the user's request. The output formats are `text` (default) and `jsonl`.
- [x] `output/text.py`:
  - hop table (UTC time, delay, from_ip, from_rdns, by_host, proto, TLS), followed by each hop's
    parse errors and, for a missing or naive timestamp, the date text,
  - auth block (header, recorded_by, method, result, reason and properties), and a DKIM
    signature block (`d= s= a= t= x=`, From signed, `h=`),
  - address block (header, display name, address, `lenient`),
  - IOC list (type, value, IP class, first source header).
  - Added during implementation: header values are untrusted, so `sanitize()` escapes Unicode
    categories Cc, Cf, Cs, Co, Zl, and Zp (ESC, CR, LF, bidirectional overrides, zero-width
    characters) as `\xnn` / `\unnnn` before printing.
- [x] `output/json_out.py`: `dataclasses.asdict` with a serializer for datetimes (ISO 8601) and IPs;
      `-f jsonl` writes 1 compact object per message per line, ASCII-only (`ensure_ascii=True`).
- [x] `output/__init__.py` (added during implementation): `compat32` decodes every header byte
      0x80..0xFF as a lone surrogate U+DC80..U+DCFF, including the bytes of valid UTF-8, and a
      lone surrogate cannot be written as UTF-8. Text output decodes valid UTF-8 sequences and
      writes each invalid byte as `\xnn`; JSON Lines keeps the surrogate as the escape `\udcnn`,
      from which a consumer recovers the byte with `encode("utf-8", "surrogateescape")`. The
      3 corpora contain no such byte; the case is covered by a synthetic test.
- [x] CLI: `mailhdr [-f text|jsonl] [-o OUT] [--mbox-split strict|stdlib] FILE...|-`.
      Writers stream 1 report at a time. An unreadable input is reported on stderr and the
      remaining inputs are processed. Exit codes (the high-severity exit code 1 was removed with
      the anomaly scope change):
  - 0: every input was read,
  - 2: input, usage, or output error (including a closed stdout pipe).
- [x] Tests: CLI tests for each format against `gmail.eml`, `sample.mbox`, `spoofed.eml`, and
      stdin; output tests for sanitization, undecodable bytes, and time/delay formatting.
- **Status: complete (2026-11-27).** `uv run pytest`: 139 passed. Both formats over the 3 corpora
  (6,047 + 1,322 + 500 messages): exit code 0, empty stderr, every jsonl line valid JSON, no ESC
  byte in the text output.
- **Exit criteria:** `uv run pytest` passes.

## Phase 6: Documentation and end-to-end verification
Read first: `PLAN.md`, `docs/evaluation.md`.
- [x] `README.md`: keep the existing license and test data sources sections, and update the status
      line. Add install (`uv tool install .`), usage examples, the statement that the tool is
      offline only, that recorded auth results are not verified, that the tool determines no
      anomalies (it saves parsed fields for another program), and the third-party attribution
      (mail-parser Apache-2.0). Update the sentence that says no corpus test exists yet.
- [x] `tests/test_corpus.py`: 1 `@pytest.mark.corpus` test per corpus, for `spamassassin/`,
      `nazario/`, and `phishing_pot/`. Each test skips when its
      subdirectory is absent. Each test runs the full analysis over every message and asserts:
      0 unhandled exceptions, the message count recorded in `docs/evaluation.md` (6,047, 1,322,
      500), and a Received parse rate (parsed `Hop`s / Received headers, from `hops.py`) at or above
      the mail-parser baseline in `docs/evaluation.md` (0.9997, 0.9995, 1.0000).
  - Added during implementation: the measured rate is rounded to 4 decimal places before the
    comparison, because the baselines are recorded to 4 places (spamassassin 32,577 / 32,588 =
    0.99966 is recorded as 0.9997). Non-message files are excluded: the corpus `LICENSE` /
    `LICENSE.txt` files, the spamassassin `.tar.bz2` archives, and the 5 spamassassin `cmds`
    files.
- [x] Run the verification checks below and record the results in `PLAN.md`.
- **Status: complete (2026-11-27).** `uv run pytest`: 139 passed, 3 skipped (the corpus tests);
  with `MAILHDR_CORPUS_DIR=~/mail-corpora`: 142 passed. Results of each check are recorded under
  "Verification" below.
- **Exit criteria:** every box in `PLAN.md` is checked.

## Verification (Phase 6, end to end)
1. `uv run pytest`: all tests pass.
2. `uv run mailhdr tests/fixtures/spoofed.eml`: the Return-Path, From, Reply-To, and To addresses
   and the recorded `dmarc=fail` result appear, and the exit code is 0.
3. `uv run mailhdr -f jsonl tests/fixtures/gmail.eml | uv run python -m json.tool`: the JSON is
   valid.
4. `uv run mailhdr tests/fixtures/sample.mbox -f jsonl`: 1 line per message, with `path#N` sources.
5. `unshare -rn uv run --offline pytest`: passes with no network namespace.
6. `uv tool install .` then `mailhdr --help`.
7. `MAILHDR_CORPUS_DIR=~/mail-corpora uv run pytest -m corpus`:
   - 0 unhandled exceptions across all corpora,
   - the Received parse rate for each corpus is at least the mail-parser baseline recorded in
     `docs/evaluation.md`.

Results (2026-11-27):
1. 139 passed, 3 skipped (the 3 corpus tests, because `MAILHDR_CORPUS_DIR` was unset).
2. Exit code 0. The address block lists Return-Path `bounce@example.biz`, From
   `alerts@example.biz` (display name `security@example.com`), Reply-To `collect@example.info`,
   and To `victim@example.net`; the auth block lists `dmarc fail` recorded by `mx.example.net`.
3. `json.tool` exit code 0.
4. 8 lines, sources `tests/fixtures/sample.mbox#1` through `#8`.
5. 139 passed, 3 skipped under `unshare -rn`.
6. `uv tool install .` installed `mailhdr==0.1.0` and `mail-parser==4.12.0` and the executable
   `~/.local/bin/mailhdr`; `mailhdr --help` prints the usage, and `mailhdr --version` prints
   `mailhdr 0.1.0`.
7. 3 passed, 0 unhandled exceptions. Measured counts equal the Phase 0 mail-parser counts:

   | Corpus | Messages | Received headers | Parsed hops | Parse rate | Baseline |
   |---|---|---|---|---|---|
   | spamassassin | 6,047 | 32,588 | 32,577 | 0.9997 | 0.9997 |
   | nazario | 1,322 | 3,947 | 3,945 | 0.9995 | 0.9995 |
   | phishing_pot | 500 | 2,117 | 2,117 | 1.0000 | 1.0000 |
