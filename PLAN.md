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
  - Spoofing and anomaly checks.
  - IOC extraction.
- Outputs: terminal report, JSON, CSV.
- **Offline only.** No DNS, HTTP, or socket traffic. No enrichment.
- No trust-boundary config. Hop trust is judged by heuristics only.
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
  - no spoofing checks,
  - no IOC list,
  - no CSV output.
- Constraint: the decoded header view applies NFC normalization with `errors="ignore"`, which can
  drop bytes. Evidence fields must use the `_raw` / `raw` values.

**mgeeky/decode-spam-headers** is a reference only, not a dependency.
- License: MIT.
- Structure: a single 274 KB script with 1 class and about 100 `test*` methods. No tests, no
  packaging.
- Runtime dependencies: 6 (`python-dateutil tldextract packaging dnspython requests colorama`).
- Network calls: DNS lookups, and HTTP requests to `login.microsoftonline.com`. The `-R` flag may
  not reach the analysis class.
- Bugs found in the code that was read, including a NameError in `testSubjecThreadTopic`.
- Value: its vendor anti-spam header knowledge (Exchange/O365, Proofpoint, Cisco, Trend Micro,
  Barracuda). Port selected header-decoding tables with MIT attribution if needed; do not import
  the script.

## Test corpora (real data; never committed; stored outside the project)
- Corpus root: `$MAILHDR_CORPUS_DIR` (default `~/mail-corpora/`, outside the repo). Each corpus goes
  in its own subdirectory. The data is untrusted (PII, live malware, phishing URLs). It is read only
  through the parser, invoked with `python -I`, and never opened in a mail client or browser.
- Recommended corpora. Sizes come from the server directory listings and the GitHub API, as
  checked on 2026-11-27:

  | Subdir | Files to fetch | Download size | License | Purpose |
  |---|---|---|---|---|
  | `spamassassin/` | 5 `20030228_*.tar.bz2` archives from spamassassin.apache.org/old/publiccorpus | 6.6 MB compressed (bzip2); uncompressed size not measured | Apache SpamAssassin corpus terms | Legacy (2002–2003) MTA Received formats |
  | `nazario/` | `phishing-2024` (15M), `phishing-2025` (18M), `20051114.mbox` (3.9M) from monkey.org/~jose/phishing | 36.9 MB | CC BY 4.0 | mbox loader; modern phishing auth headers; spoofing checks |
  | `phishing_pot/` | the 500 most recent `.eml` files from `email/`, via the GitHub tree API or a sparse checkout | 61.3 MB, estimated from the 122,529-byte mean file size. The full set is 12,864 files and 1,576,217,980 bytes. | CC BY-NC 4.0 | Modern Authentication-Results, ARC, and O365 headers |

- Optional: `lore/`, a few hundred legitimate messages exported from lore.kernel.org, for the
  false-positive baseline. Its size has not been measured.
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
docs/evaluation.md         # Phase 0 results
src/mailhdr/
  __init__.py  cli.py  loader.py  model.py
  hops.py                  # adapter: mail-parser receiveds -> Hop; From-clause split; TLS flag; UTC dates
  auth.py  anomalies.py  iocs.py  _tokens.py
  output/text.py  output/json_out.py  output/csv_out.py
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
  - `Finding(severity: info|warn|high, code, message, evidence)`
  - `Ioc(type, value, source_header, ip_class)`
  - `Report(source, message_id, hops, auth, dkim, findings, iocs, headers_raw)`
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

## Phase 4: Anomalies and IOCs
Read first: `PLAN.md`, `src/mailhdr/model.py`, `src/mailhdr/hops.py`, `src/mailhdr/auth.py`.
- [ ] `anomalies.py` Findings:
  - Domain mismatches between From and each of Return-Path, Sender, Reply-To, the Message-ID
    domain, and the DKIM `d=` domain. Registrable domain = the last 2 labels, or the last 3 when
    the second-level label is one of `co com org net ac gov edu`. Document this as a heuristic; no
    public suffix list.
  - Recorded `dmarc=fail`, `spf=fail|softfail`, and `dkim=fail`.
  - A display name that contains an email address different from the actual address.
  - Missing `Date`/`From`/`Message-ID`, or zero Received headers.
  - Duplicate singleton headers (RFC 5322 §3.6).
  - A private, loopback, link-local, or reserved IP in a non-origin hop.
  - A HELO name that is a bare IP, or that differs from the rDNS name.
  - A Received header that mail-parser could not parse.
- [ ] `iocs.py`: extract IPv4/IPv6 (validated with `ipaddress`), email addresses, hostnames, and
      URLs from all headers. Read `X-Originating-IP`, `X-Sender-IP`, `X-Mailer`, `User-Agent`, and
      the `X-MS-Exchange-*` client IP headers explicitly. Classify IPs as
      global/private/loopback/link-local/reserved. Deduplicate per message.
- [ ] Optional: port a small table of vendor anti-spam headers (O365
      `X-Forefront-Antispam-Report` SCL/SFV/CIP fields) from decode-spam-headers, with the MIT
      attribution in the file header.
- [ ] Tests: one targeted assertion per Finding code, and an IOC dedup test.
- **Exit criteria:** `uv run pytest` passes; `spoofed.eml` produces `from_domain_mismatch` and
  `dmarc_fail`.

## Phase 5: Output and CLI
Read first: `PLAN.md`, `src/mailhdr/model.py`, `src/mailhdr/cli.py`.
- [ ] `output/text.py`:
  - hop table (UTC time, delay, from_ip, from_rdns, by_host, proto, TLS),
  - auth block,
  - findings sorted high → info,
  - IOC list.
- [ ] `output/json_out.py`: `dataclasses.asdict` with a serializer for datetimes (ISO 8601) and IPs.
      Write a JSON array for multiple messages; `--jsonl` writes 1 object per line.
- [ ] `output/csv_out.py`: one row per hop, with columns
      `source,message_id,hop_index,timestamp_utc,delay_s,from_helo,from_rdns,from_ip,by_host,with,tls,id,for,flags`.
      `--csv-iocs PATH` writes an IOC CSV.
- [ ] CLI: `mailhdr [-f text|json|jsonl|csv] [--csv-iocs PATH] [-o OUT] FILE...|-`.
      Exit codes:
  - 0: no high-severity Findings,
  - 1: at least one high-severity Finding,
  - 2: input or usage error.
- [ ] Tests: CLI tests for each format against `gmail.eml` and `sample.mbox`.
- **Exit criteria:** `uv run pytest` passes.

## Phase 6: Documentation and end-to-end verification
Read first: `PLAN.md`, `docs/evaluation.md`.
- [ ] `README.md`: keep the existing license and test data sources sections, and update the status
      line. Add install (`uv tool install .`), usage examples, the statement that the tool is
      offline only and recorded auth results are not verified, the registrable-domain heuristic
      limitation, and third-party attributions (mail-parser Apache-2.0, and decode-spam-headers MIT
      if any tables were ported). Update the sentence that says no corpus test exists yet.
- [ ] `tests/test_corpus.py`: 1 `@pytest.mark.corpus` test per corpus, for `spamassassin/`,
      `nazario/`, and `phishing_pot/` (and `lore/` if it was fetched). Each test skips when its
      subdirectory is absent. Each test runs the full analysis over every message and asserts:
      0 unhandled exceptions, the message count recorded in `docs/evaluation.md` (6,047, 1,322,
      500), and a Received parse rate (parsed `Hop`s / Received headers, from `hops.py`) at or above
      the mail-parser baseline in `docs/evaluation.md` (0.9997, 0.9995, 1.0000).
- [ ] Run the verification checks below and record the results in `PLAN.md`.
- **Exit criteria:** every box in `PLAN.md` is checked.

## Verification (Phase 6, end to end)
1. `uv run pytest`: all tests pass.
2. `uv run mailhdr tests/fixtures/spoofed.eml`: the expected Findings appear and the exit code is 1.
3. `uv run mailhdr -f json tests/fixtures/gmail.eml | python3 -m json.tool`: the JSON is valid.
4. `uv run mailhdr tests/fixtures/sample.mbox -f jsonl`: 1 line per message, with `path#N` sources.
5. `uv run mailhdr -f csv tests/fixtures/*.eml > hops.csv`: every row has 14 columns.
6. `unshare -rn uv run --offline pytest`: passes with no network namespace.
7. `uv tool install .` then `mailhdr --help`.
8. `MAILHDR_CORPUS_DIR=~/mail-corpora uv run pytest -m corpus`:
   - 0 unhandled exceptions across all corpora,
   - the Received parse rate for each corpus is at least the mail-parser baseline recorded in
     `docs/evaluation.md`,
   - if `lore/` was fetched, the count of high-severity Findings on it (legitimate mail) is
     recorded in `PLAN.md` as the false-positive baseline.
