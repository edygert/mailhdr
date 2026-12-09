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
  - Artifact extraction (the IP addresses, email addresses, hostnames, URLs, and mailer strings
    in the headers; no judgment about the message).
- **Parsing only; no anomaly detection.** The tool parses the headers and saves the data fields.
  It contains no anomaly rules, severities, scores, or heuristic judgments (such as hop trust or
  registrable-domain guessing). Determining anomalies from the saved fields is left to a
  separate program.
- Outputs: terminal report and JSON Lines.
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
  - no artifact list.
- Constraint: the decoded header view applies NFC normalization with `errors="ignore"`, which can
  drop bytes. Evidence fields must use the `_raw` / `raw` values.

**mgeeky/decode-spam-headers** was evaluated in Phase 0 and is not used: not a dependency, and no
code or tables are ported from it.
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
- Recommended corpora: the table below. Sizes come from the server directory listings and the
  GitHub API, as checked on 2026-11-27.

| Subdir | Files to fetch | Download size | License | Purpose |
|---|---|---|---|---|
| `spamassassin/` | 5 `20030228_*.tar.bz2` archives from spamassassin.apache.org/old/publiccorpus | 6.6 MB compressed (bzip2); uncompressed size not measured | Apache SpamAssassin corpus terms | Legacy (2002–2003) MTA Received formats |
| `nazario/` | `phishing-2024` (15M), `phishing-2025` (18M), `20051114.mbox` (3.9M) from monkey.org/~jose/phishing | 36.9 MB | CC BY 4.0 | mbox loader; modern phishing auth headers; address headers |
| `phishing_pot/` | the 500 most recent `.eml` files from `email/`, via the GitHub tree API or a sparse checkout | 61.3 MB, estimated from the 122,529-byte mean file size. The full set is 12,864 files and 1,576,217,980 bytes. | CC BY-NC 4.0 | Modern Authentication-Results, ARC, and O365 headers |

- Excluded:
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
docs/evaluation.md         # base-library evaluation; fixture and corpus parse results
src/mailhdr/
  __init__.py              # public library API: the names in __all__ (Phase 13)
  api.py                   # iter_reports, iter_reports_bytes, analyze_bytes (Phase 13)
  __main__.py  py.typed    # python -m mailhdr; PEP 561 marker (Phase 13)
  cli.py  loader.py  model.py
  hops.py                  # adapter: mail-parser receiveds -> Hop; From-clause split; TLS flag; UTC dates
  auth.py  addresses.py  artifacts.py  analyze.py  _tokens.py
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
  - `Artifact(type, value, source_header, ip_class)`
  - `Report(source, message_id, hops, auth, dkim, addresses, artifacts, headers_raw)` (`Address` and
    `Report.addresses` are added in Phase 4; Phase 10 replaces `message_id` with `message_ids` and
    adds `mbox_from_line` and `mbox_offset`, and adds fields to `Hop`, `AuthResult`, `DkimSig`,
    and `Artifact`; Phase 12 adds `Artifact.query_params`; Phase 14 adds `Subject` and
    `Report.subjects`; `src/mailhdr/model.py` and
    `README.md` list the current fields)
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

## Phase 4: Address fields and artifacts
Read first: `PLAN.md`, `src/mailhdr/model.py`, `src/mailhdr/hops.py`, `src/mailhdr/auth.py`.

- [x] `addresses.py` and `model.Address`: parse From, Sender, Reply-To, To, Cc, Bcc, the
      `Resent-*` address fields, and Return-Path into 1 `Address` per mailbox (header name, raw
      value, RFC 2047-decoded display name, address, local part, domain). Return-Path `<>` gives
      `address = ""`; a value with no parseable mailbox gives `address = None` with `raw` kept.
  - Added after the corpus run: Python 3.12 strict `getaddresses` returned no mailbox for 230
    corpus values that contain `@`, including the unquoted display-name form
    `security@paypal.com <service@paypal.com>` (nazario). A documented lenient fallback reads
    them and sets `Address.lenient = True`.
- [x] `artifacts.py`: extract IPv4/IPv6 (validated with `ipaddress`), email addresses, hostnames, and
      URLs from all headers. Read `X-Originating-IP`, `X-Sender-IP`, `X-Mailer`, `User-Agent`, and
      the `X-MS-Exchange-*` client IP headers explicitly. Classify IPs as
      global/private/loopback/link-local/reserved. Deduplicate per message.
  - Added during implementation: `IpClass.DOCUMENTATION` (RFC 5737, RFC 3849, RFC 9637).
    `ipaddress` reports these ranges as `is_private`; the class keeps them distinct from
    RFC 1918 addresses.
  - Hostnames come from structured positions (hop fields, email and URL domains, Message-ID
    right sides, DKIM `d=`, `recorded_by`), not a free-text regex, which matches
    Authentication-Results tokens such as `header.from`.
  - Dedup key is `(type, value)`; the kept artifact has the first source header, and the
    client-address and mailer headers are read before the rest.
- [x] `analyze.py` (added to the target layout): `analyze(source, parsed) -> Report` runs hops,
      auth, addresses, and artifacts, for Phases 5 and 6.
- [x] Tests: address parsing (multiple mailboxes, groups, encoded display names, null
      Return-Path, lenient fallback), IP classification, artifact extraction, and an artifact
      dedup test.
- **Status: complete (2026-11-27).** `uv run pytest`: 125 passed (also under `unshare -rn`).
  Corpus run over spamassassin, nazario, and phishing_pot (7,869 messages): 0 exceptions;
  38,616 `Address` objects, of which 292 are `lenient`, 96 are a null Return-Path, and 322 have
  no mailbox (4 of those 322 values contain `@`). Details in `docs/evaluation.md`.
- **Exit criteria:** `uv run pytest` passes; `spoofed.eml` yields its Return-Path, From (display
  name `security@example.com`, address `alerts@example.biz`), Reply-To, and To addresses, and
  its recorded `dmarc=fail` result.

## Phase 5: Output and CLI
Read first: `PLAN.md`, `src/mailhdr/model.py`, `src/mailhdr/cli.py`.

- [x] `output/text.py`:
  - hop table (UTC time, delay, from_ip, from_rdns, by_host, proto, TLS), followed by each hop's
    parse errors and, for a missing or naive timestamp, the date text,
  - auth block (header, recorded_by, method, result, reason and properties), and a DKIM
    signature block (`d= s= a= t= x=`, From signed, `h=`),
  - address block (header, display name, address, `lenient`),
  - artifact list (type, value, IP class, first source header).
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
      remaining inputs are processed. Exit codes:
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
7. 3 passed, 0 unhandled exceptions. Measured counts equal the Phase 0 mail-parser counts (table
   below).

| Corpus | Messages | Received headers | Parsed hops | Parse rate | Baseline |
|---|---|---|---|---|---|
| spamassassin | 6,047 | 32,588 | 32,577 | 0.9997 | 0.9997 |
| nazario | 1,322 | 3,947 | 3,945 | 0.9995 | 0.9995 |
| phishing_pot | 500 | 2,117 | 2,117 | 1.0000 | 1.0000 |

## Phase 7: Third-party parser vectors and the hunny corpus
Read first: `PLAN.md`, `docs/evaluation.md`, `tests/test_corpus.py`.
- [x] Copy, unmodified, into `tests/fixtures/thirdparty/`: stalwartlabs/mail-parser
      `resources/received.json`, `date.json`, `address.json` (commit
      `267239755e5a7a60c2a0c6eecb18c71dffbe7e95`, used under MIT) and GMime
      `tests/data/authentication-results/vectors.tsv` (commit
      `2e7d42c5c6cb0e7e6acab4df0787a06acde36b08`, MIT, MimeKit inputs). Add both MIT license
      texts under `tests/fixtures/thirdparty/LICENSES/`, and the files, commits, and SHA-256
      sums to `ATTRIBUTION.md`.
- [x] `tests/test_vectors.py`: for each of the 4 sets, assert 0 exceptions over every input, and
      an agreement count with the upstream expectation at or above the count measured on
      2026-11-27.
- [x] Fetch the 54 Hunny Software `.eml` files and `COPYING` from stalwart
      `resources/eml/legacy/` (same commit) into `$MAILHDR_CORPUS_DIR/hunny/` (not committed).
      Add `hunny` (54 messages) to `tests/test_corpus.py`, and `COPYING` to its exclusions.
- [x] Record the vector agreement counts, the disagreement classes, and the hunny results in
      `docs/evaluation.md`; add the vector files and the hunny corpus to `README.md`.
- **Status: complete (2026-11-27).** `uv run pytest`: 150 passed, 4 skipped (also under
  `unshare -rn`); with `MAILHDR_CORPUS_DIR=~/mail-corpora`: 154 passed. The vectors expose 3
  `mailhdr` errors, recorded in `docs/evaluation.md` and not fixed in this phase: the first
  mailbox of each group is lost when a value has more than one group (9 vectors), a value with
  only a display name yields an `Address.address` without `@` (8 vectors), and a 2-digit year
  below 69 is read as 20yy instead of the RFC 5322 section 4.3 rule (1 vector).
- **Exit criteria:** `uv run pytest` passes.

## Phase 8: Fix the parse errors found by the vectors
Read first: `PLAN.md`, `docs/evaluation.md` ("Parser test vectors"), `src/mailhdr/addresses.py`,
`src/mailhdr/hops.py`.
- [x] `addresses.py`: remove a leading group display name (`one:`, `"List 1":`) from each
      fallback segment, so that every member of a value with more than 1 group is recorded.
- [x] `addresses.py`: record no address without `@`. When strict `getaddresses` returns an entry
      without `@` (`('', 'John')` for `John Doe`), pass the value to the fallback parser; a value
      with no mailbox gives `address = None`.
- [x] `addresses.py`: remove whitespace around `@` and `.` in an unquoted addr-spec
      (`pete @silly .test` becomes `pete@silly.test`); keep other whitespace as written.
- [x] `hops.py`: correct a 2- or 3-digit year read by `parsedate_to_datetime` to the RFC 5322
      section 4.3 rule.
- [x] Unit tests for each fix; raise `ADDRESS_AGREE` in `tests/test_vectors.py` to 115; update the
      vector and corpus address figures in `docs/evaluation.md`.
- **Status: complete (2026-11-27).** `uv run pytest`: 158 passed, 4 skipped. Address vector
  agreement 115 of 141 (16 vectors gained, 4 bare-word vectors lost, 1 gained by the whitespace
  fix). Date vector agreement stays 43 of 71: `1 Jul 50` now agrees and `1 Jul 121` now
  disagrees, because stalwart keeps the year 121. Corpus address changes: no-mailbox values
  322 → 339 (Return-Path `MAILER-DAEMON` and other values without `@`), `lenient` objects
  292 → 297. No corpus Received date has a 2-digit year of 50–99 or a 3-digit year.
- **Exit criteria:** `uv run pytest` passes.

## Phase 9: RFC interpretation only; flag RFC-invalid values
Read first: `PLAN.md`, `docs/evaluation.md`, `src/mailhdr/hops.py`, `src/mailhdr/auth.py`,
`src/mailhdr/addresses.py`.

Rule (2026-11-27): a field gets the meaning the RFCs define; a value with no clear meaning gets no
interpreted value; RFC-invalid input that is still recorded is flagged (`lenient`,
`parse_errors`), and the raw text is kept.
- [x] Dates: an invalid numeric zone (`+5`, `-400`) and an unknown zone name (`CEST`, military
      letters) keep the wall-clock time with no offset (`received_date_invalid_zone`,
      `received_date_unknown_zone`); a date that is not RFC 5322 syntax is flagged
      `received_date_nonstandard`; a 12-hour time and a colon offset are rewritten to RFC 5322
      form; mail-parser's `date_utc` is used only for an RFC offset or no zone.
- [x] Addresses: an address that is not an RFC 5322 addr-spec goes to the flagged fallback; a
      value with an unclosed quoted string or comment gives no mailbox; the fallback records no
      display name when a segment yields no mailbox.
- [x] Authentication-Results: `AuthResult.lenient` for values that are not RFC 8601 syntax; CFWS
      around `/`, `.`, `=`; an `i=N` first segment is not a result; `recorded_by` only for an
      RFC 2045 value in the authserv-id position.
- [x] `tests/test_vectors.py` asserts exact agreement counts; `tests/test_corpus.py` asserts
      exact message, Received header, and parsed-hop counts.
- [x] `scripts/fetch-corpora.sh` and `scripts/corpora.sha256` (565 files) download and verify
      the 4 corpora.
- **Status: complete (2026-11-28).**

## Phase 10: Forensic-correctness audit fixes
Read first: `PLAN.md`, `docs/evaluation.md`.

An audit of every reported field (2026-11-28) found 19 cases where a field reported an unknown
value as known, a value the header does not state, or lost or merged data. Fixes:
- [x] `Hop.raw` from `Message.raw_items()` (mail-parser's `received_raw` replaces 8-bit bytes
      with U+FFFD).
- [x] `received_date_weekday_mismatch` for a weekday that contradicts the date (RFC 5322
      section 3.3); `delay_s` is null next to such a hop.
- [x] `Hop.tls`: true (stated), false (`TLS-CIPHER: <none>`), null (not stated, or both);
      `Hop.tls_evidence`; TLS only from explicit protocol or cipher statements.
- [x] `Hop.from_rdns` keeps `unknown` as written; `Hop.from_comments`; the unparsed-hop date is
      the text after the last `;` outside comments; `received_from_ip_nonstandard`.
- [x] Received-SPF `recorded_by` only from `receiver=`; ARC-Seal `recorded_by` null.
- [x] Duplicate DKIM and ARC-Seal tags and duplicate Authentication-Results properties are
      reported as ambiguous (`duplicate_tags`, `duplicate_properties`, `DkimSig.lenient`); the
      method version is kept (`method_version`); `DkimSig.from_signed` is null without `h=`.
- [x] RFC 2047 decoding keeps an encoded word with an unknown charset or invalid bytes as
      written.
- [x] Artifacts: `key=` removed only for RFC 8601 and RFC 7208 keys; `Artifact.free_text` for IPs found
      only in free text; email local parts compared exactly; IDN top-level domains and domain
      literals extracted; each hop's `from_ip` added.
- [x] `Report.message_ids` (every Message-ID, comments removed) replaces `message_id`;
      `Report.mbox_from_line` and `Report.mbox_offset` record each mbox split.
- **Status: complete (2026-11-28).** `uv run pytest`: 196 passed, 4 skipped (also under
  `unshare -rn`); with `MAILHDR_CORPUS_DIR=~/mail-corpora`: 200 passed. Figures in
  `docs/evaluation.md`.
- **Exit criteria:** `uv run pytest` passes.

## Phase 11: Text report format; "artifacts"
Read first: `PLAN.md`, `src/mailhdr/output/text.py`, `README.md` ("Text report").
- [x] Text report: 1 section per message within 100 columns, in the order source (mbox
      separator, Message-ID, Date and Subject as written, Subject decoded), addresses, Received
      hops (1 block per hop, parse errors as `!` lines inside the hop), authentication results
      grouped by header, DKIM signatures, artifacts grouped by type. Flags in capitals. A list of
      items wraps between items; a single value that does not fit is truncated with
      `...(+N chars)` (JSON Lines keeps the full value); artifact values are truncated at 48
      columns.
- [x] `AuthResult.header_index` and `DkimSig.header_index`: the position of the source header in
      `headers_raw`, used to group results by header.
- [x] The extracted IP addresses, email addresses, hostnames, URLs, and mailer strings are named
      artifacts (`Artifact`, `Report.artifacts`, `mailhdr.artifacts`), a term with no judgment
      about the message.
- **Status: complete (2026-11-28).** `uv run pytest`: 199 passed, 4 skipped (also under
  `unshare -rn`); corpus tests 4 passed. The text output of the 4 corpora (7,923 reports) has 0
  lines over 100 columns and 0 ESC bytes.
- **Exit criteria:** `uv run pytest` passes.

## Phase 12: URL query parameters; pip install
Read first: `src/mailhdr/artifacts.py` (`url_query_params`), `README.md` (JSON Lines fields).
- [x] `Artifact.query_params`: for a `url` artifact, 1 `QueryParam(name, value, name_decoded,
      value_decoded)` per `&`-separated field of the RFC 3986 query component, in URL order,
      with repeated names kept; `value` is None for a field with no `=`. Decoding is RFC 3986
      percent-decoding as UTF-8 with `surrogateescape`; `+` is not decoded to a space. A `?`
      after the first `#` is part of the fragment. None for other artifact types. JSON Lines
      only; the text report is unchanged.
- [x] README: install with pip from the GitHub URL or a local checkout.
- **Status: complete (2026-11-28).** `uv run pytest`: 201 passed, 4 skipped. The text report of
  the 8 `tests/fixtures/*.eml` files is byte-identical before and after the change. `pip install`
  of the checkout into a new Python 3.12 venv installs a working `mailhdr` command.
- **Exit criteria:** `uv run pytest` passes.

## Phase 13: Python library API; version 0.3.0
Read first: `src/mailhdr/cli.py` (`_Run.reports`), `src/mailhdr/loader.py`,
`src/mailhdr/output/json_out.py`, `README.md` ("Library use").
- [x] `loader.iter_message_sources_from_bytes(data, source_id, mbox_split, mbox_path)`: the mbox
      detection and splitting that `iter_message_sources` runs after reading the file, so that
      in-memory data is split the same way. `iter_message_sources` accepts `os.PathLike`.
- [x] `api.py`: `iter_reports(path)`, `iter_reports_bytes(data, source)`, and
      `analyze_bytes(raw, source)` build `Report` objects without exposing mail-parser's
      `MailParser` type. They raise `LoaderError` and do not configure logging.
      `cli._Run.reports` calls `iter_reports`.
- [x] `json_out.report_to_dict`: the JSON Lines object as a JSON-compatible `dict`;
      `report_to_json` is `json.dumps` of that dict.
- [x] `mailhdr.__all__` lists the 19 public names; the submodules are documented as internal.
- [x] `python -m mailhdr`, `py.typed`, and the hatch dynamic version read from `__version__`.
- [x] Version 0.3.0: `__version__` and the 3 version references in `README.md`; tag `v0.3.0`
      and GitHub release "mailhdr 0.3.0".
- **Status: complete (2026-11-29).** `uv run pytest`: 278 passed, 4 skipped (also under
  `unshare -rn`); with `MAILHDR_CORPUS_DIR=~/mail-corpora`: corpus tests 4 passed. The text and
  JSON Lines output for the 17 committed fixtures in `strict` and `stdlib` modes, a stdin run,
  and a missing-file run (210 captured stdout, stderr, and exit-code files) is byte-identical
  before and after the change. `uv build` produces `mailhdr-0.3.0-py3-none-any.whl`, which
  contains `py.typed` and `__main__.py`.
- **Exit criteria:** `uv run pytest` passes, and the CLI output is byte-identical except for
  `--version`.

## Phase 14: Decoded Subject in JSON Lines; version 0.4.0
Read first: `src/mailhdr/auth.py` (`decode_encoded_words`), `src/mailhdr/analyze.py`
(`message_ids`), `README.md` (JSON Lines fields).
- [x] `auth.decode_header_text(value)`: the value unfolded, with every RFC 2047 encoded word
      decoded with its stated charset; None when any encoded word does not decode (unknown
      charset, or bytes not valid in that charset). `decode_encoded_words` shares its decoding
      loop and returns the same results as before.
- [x] `Subject(raw, decoded)` and `Report.subjects`: 1 entry per `Subject` header, in file
      order; more than 1 entry means the subject is ambiguous. `raw` is the value as written;
      `decoded` is `decode_header_text(raw)`. JSON Lines only; the text report is unchanged.
- [x] `Subject` added to `mailhdr.__all__` (20 public names); README JSON Lines table and
      public API table.
- [x] Version 0.4.0: `__version__` and the 3 version references in `README.md`; tag `v0.4.0`
      and GitHub release "mailhdr 0.4.0".
- **Status: complete (2026-12-08).** `uv run pytest`: 279 passed, 4 skipped. The text report of
  the 8 `tests/fixtures/*.eml` files is byte-identical before and after the change.
- **Exit criteria:** `uv run pytest` passes, and the text report is byte-identical.

## Phase 15: OTHER HEADERS text section; verbatim header values; version 0.5.0
Read first: `src/mailhdr/loader.py` (`header_fields`), `src/mailhdr/output/text.py`
(`other_headers`), `README.md` (text report sections, JSON Lines fields).
- [x] `loader.header_fields(raw, parsed)`: re-splits the header bytes with `email.feedparser`
      and a `compat32` subclass whose `header_source_parse` removes only the line terminator
      that ends the field, so each value keeps its leading whitespace and folds. The fields are
      checked against `Message.raw_items()` (same names, equal values after `compat32`
      stripping); on any difference the `raw_items()` values are used, so `header_index` keeps
      referring to mail-parser's list.
- [x] `analyze(source, raw, ...)` takes the message bytes and parses them; `headers_raw`,
      `hops[].raw`, `addresses[].raw`, and `subjects[].raw` are the verbatim values.
      `subjects[].decoded` has the leading whitespace removed, as before.
- [x] Text report section 7, `OTHER HEADERS`: every header whose content no earlier section
      shows (not Message-ID, Date, Subject, Received, an address header, or an authentication
      header that yielded a result or signature), value whitespace-collapsed. With it the text
      report shows the content of every `headers_raw` field.
- [x] Version 0.5.0: `__version__` and the 3 version references in `README.md`; tag `v0.5.0`
      and GitHub release "mailhdr 0.5.0".
- **Status: complete (2026-12-08).** `uv run pytest`: 283 passed, 4 skipped. The text report of
  the 8 `tests/fixtures/*.eml` files is the 0.4.0 report with the `OTHER HEADERS` section
  appended; the JSON Lines output of the committed fixtures differs only by the leading
  whitespace of `headers_raw`, `hops[].raw`, `addresses[].raw`, and `subjects[].raw` values.
- **Exit criteria:** `uv run pytest` passes; the text report differs from 0.4.0 only by the
  added `OTHER HEADERS` section; the JSON Lines output differs only by the leading whitespace of
  the `raw` values.

## Phase 16: DuckDB import document; README clarity; version 0.5.1
Read first: `docs/duckdb.md`, `scripts/rewrite-surrogates.py`.
- [x] `docs/duckdb.md`: the steps to import JSON Lines output into DuckDB with
      `read_json_auto(..., format = 'newline_delimited', sample_size = -1)`, the column types
      DuckDB assigns, timestamp typing, and `unnest` queries. Tested with DuckDB 2.0.1.
- [x] `scripts/rewrite-surrogates.py`: DuckDB rejects the lone surrogate escapes
      `\udc80`..`\udcff` as malformed JSON. The script writes each one as its 6-character
      escape text and adds the field `jsonl_surrogates_rewritten` to each record.
- [x] `README.md`: dense passages rewritten as shorter sentences and lists; no described
      behavior changed.
- [x] Version 0.5.1: `__version__` and the 3 version references in `README.md`; tag `v0.5.1`
      and GitHub release "mailhdr 0.5.1".
- **Status: complete (2026-12-08).** `uv run pytest`: 283 passed, 4 skipped. No source file
  other than `src/mailhdr/__init__.py` (the version string) changed.

## Phase 17: input lists, stdin default, directories, empty input; version 0.6.0
Read first: `src/mailhdr/cli.py` (`read_list`, `_Run`), `src/mailhdr/loader.py`
(`iter_message_sources`), `README.md` (Usage, Many files).
- [x] `loader.iter_message_sources`: a 0-byte file or stdin raises
      `LoaderError("PATH: empty input (0 bytes)")`. Before, it produced 1 report with every field
      empty and exit 0. `iter_reports_bytes` and `analyze_bytes` are unchanged.
- [x] With no FILE and no `--files-from`, stdin is read when it is not a terminal; a terminal
      stdin is a usage error (exit 2). `source` stays `-`.
- [x] `--files-from LIST` (`-` = stdin) and `-0`/`--null`: paths separated by LF or NUL; only
      the separator is removed; empty entries ignored; entries decoded with `os.fsdecode`;
      processed after the FILE arguments; an entry `-` is `./-`; never glob-expanded.
- [x] `-r`/`--recursive`: `os.walk` with `followlinks=False`; the files of a directory, then its
      subdirectories, in code-point order; hidden names included; symbolic links and special
      files in the walk reported as skipped without changing the exit code. A directory without
      `-r` is an error.
- [x] `-g`/`--glob`: a FILE argument that contains `*`, `?`, or `[` is expanded with
      `glob.glob`, sorted by code point; 0 matches is an error. Opt-in, so that a missing literal
      name such as `msg[1].eml` is never replaced by `msg1.eml`.
- [x] `README.md`: Usage table, input errors, and a "Many files" section with the `xargs`
      constraints (`-r`; `-0` or `-d '\n'`; no `-o` with batches; no `-P` into 1 pipe, because
      a JSON line can exceed the 4,096-byte `PIPE_BUF`).
- [x] Version 0.6.0: `__version__` and the 3 version references in `README.md`.
- [ ] Tag `v0.6.0` and GitHub release "mailhdr 0.6.0".
- **Status: complete except the tag and release (2026-12-09).** `uv run pytest`: 306 passed,
  4 skipped. The text and JSON Lines output of the 8 `tests/fixtures/*.eml` and 2
  `tests/fixtures/*.mbox` files is byte-identical to 0.5.1. `find tests/fixtures -type f | sort
  | mailhdr -f jsonl --files-from -` output is byte-identical to the same list passed through
  `xargs -d '\n'` (32 records), and `-r tests/fixtures` yields the same 32 sources.
- **Exit criteria:** `uv run pytest` passes; output for existing inputs is unchanged from 0.5.1.
