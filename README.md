# mailhdr

Offline email header analyzer for forensic review of `.eml` and mbox files. It reports the
Received-chain hops, the SPF/DKIM/DMARC results recorded in the headers (not re-verified), the
parsed address headers, and extracted IOCs, as a terminal text report or JSON Lines. It makes no
DNS, HTTP, or socket connections. It parses and saves header data only and determines no
anomalies; that is left to the program that reads its output.

Status: version 0.1.0. Phases 0 to 6 of `PLAN.md` are complete (evaluation, data model,
`.eml`/mbox loader, Received-header hop parsing, parsing of the recorded
Authentication-Results, ARC, Received-SPF, and DKIM-Signature headers, address-header parsing,
IOC extraction, the text and JSON Lines output formats, corpus tests, and end-to-end
verification).

## Scope

- **Offline only.** The tool opens no DNS, HTTP, or socket connection, and performs no
  enrichment (no reverse DNS, WHOIS, geolocation, or reputation lookups). The test suite passes
  under `unshare -rn`, in a network namespace with no usable interface.
- **Recorded authentication results are not verified.** The SPF, DKIM, DMARC, and ARC results
  are the values that receiving hosts wrote into `Authentication-Results`,
  `ARC-Authentication-Results`, `ARC-Seal`, and `Received-SPF`. Each result carries
  `recorded_by` (the authserv-id or receiver host named in the header) and `verified = false`.
  `DKIM-Signature` tags are parsed; signatures are not checked. Any header, including these, can
  be written by the sender or by any hop.
- **No anomaly detection.** The tool parses the headers and saves the data fields. It contains no
  anomaly rules, findings, severities, scores, or hop-trust judgments. Determining anomalies from
  the saved fields is left to the program that reads the JSON Lines output.
- Inputs: a single `.eml` file or raw header text, an mbox file (detected by a first line that
  starts with `From `), or stdin (`-`). Messages carved from packet captures or converted from
  `.msg` files must be converted to `.eml` by another tool first.

## Install

Requires Python 3.12 or later and [uv](https://docs.astral.sh/uv/).

```sh
uv tool install .      # installs the `mailhdr` command from this checkout
mailhdr --help
```

To run from the checkout without installing: `uv run mailhdr ...`.

## Usage

```
mailhdr [-f text|jsonl] [-o OUT] [--mbox-split strict|stdlib] FILE... | -
```

| Option | Meaning |
|---|---|
| `-f text` (default) | Terminal report: hop table, authentication results, DKIM signatures, addresses, IOCs |
| `-f jsonl` | 1 compact JSON object per message, 1 object per line, ASCII-only |
| `-o OUT` | Write to `OUT` instead of stdout |
| `--mbox-split strict` (default) | A `From ` line separates messages only when it is at offset 0 or follows an empty line, and the next line is a header field. Unescaped `From ` lines in bodies do not split a message. |
| `--mbox-split stdlib` | Split as Python's `mailbox.mbox` does |

Exit codes: 0 when every input was read; 2 on an input, usage, or output error (including a
closed stdout pipe). An unreadable input is reported on stderr and the remaining inputs are still
processed.

Examples:

```sh
mailhdr message.eml                         # terminal report
mailhdr -f jsonl mailbox.mbox -o out.jsonl  # 1 line per message; source is "mailbox.mbox#N", N from 1
cat message.eml | mailhdr -                 # read stdin
mailhdr -f jsonl a.eml b.eml | jq -c '.auth[] | select(.method == "dmarc")'
```

Text output for `tests/fixtures/spoofed.eml` (abridged; the IOC list is cut to 4 of its 15 lines):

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

Header values are untrusted. The text report escapes control, format, surrogate, private-use,
and line/paragraph-separator characters (Unicode categories Cc, Cf, Cs, Co, Zl, Zp) as `\xnn` /
`\unnnn` before printing.

### JSON Lines fields

Each line is 1 `Report` object (`src/mailhdr/model.py`). Datetimes are ISO 8601 strings; IP
addresses are strings.

| Key | Contents |
|---|---|
| `source` | Input path, `path#N` for message N (from 1) of an mbox, or `-` for stdin |
| `message_id` | `Message-ID` value, or `null` |
| `hops` | Received hops, origin first: `index raw from_helo from_rdns from_ip by_host with_proto tls id for_addr timestamp timestamp_raw delay_s parse_errors` |
| `auth` | Recorded results: `source_header method result raw recorded_by reason properties arc_instance verified` |
| `dkim` | DKIM-Signature tags: `raw tags version algorithm canonicalization domain selector signed_at expires_at signed_headers body_hash from_signed verified` |
| `addresses` | 1 object per mailbox: `header raw display_name address local_part domain lenient` |
| `iocs` | Deduplicated per message by `(type, value)`: `type value source_header ip_class` |
| `headers_raw` | Every header as a `[name, raw value]` pair, in file order |

A header byte 0x80..0xFF that is not valid UTF-8 appears in JSON as the escape `\udcnn`; a
consumer recovers the original byte with `str.encode("utf-8", "surrogateescape")`.

## License

MIT. See `LICENSE`. The third-party files under `tests/fixtures/thirdparty/` keep their upstream
licenses (Apache-2.0 and PSF License Version 2); see `tests/fixtures/thirdparty/ATTRIBUTION.md`.

### Third-party software

`mailhdr` depends on [SpamScope/mail-parser](https://github.com/SpamScope/mail-parser)
(`mail-parser==4.12.0`, Apache-2.0), which parses each message and splits the Received headers
into clauses. mail-parser is installed as a dependency and is not copied into this repository.

## Test data sources

### Committed fixtures (`tests/fixtures/`)

| Files | Source | License |
|---|---|---|
| `gmail.eml`, `o365_exchange.eml`, `postfix.eml`, `sendmail.eml`, `qmail.eml`, `spoofed.eml`, `malformed_received.eml`, `ipv6_hops.eml`, `unescaped_from.mbox` | Written for this project. Synthetic headers. Sender and recipient addresses use `example.*` domains, and external hop addresses are RFC 5737 / RFC 3849 documentation addresses. Exceptions, which imitate the real header formats: `gmail.eml` names the Google hosts `mx.google.com` and `google.com` and has 2 addresses in `2002::/16`; `o365_exchange.eml` has 3 addresses in Microsoft's `2603:10b6::/32`. Internal hops use RFC 1918 and loopback addresses. | MIT (this project) |
| `sample.mbox` | Generated from the 8 synthetic `.eml` files above with the stdlib `mailbox.mbox` class. | MIT (this project) |
| `thirdparty/mailparser_*.eml` (5 files) | [SpamScope/mail-parser](https://github.com/SpamScope/mail-parser) `tests/mails/`, copied unmodified | Apache-2.0 |
| `thirdparty/cpython_*.eml` (2 files) | [python/cpython](https://github.com/python/cpython) `Lib/test/test_email/data/`, copied unmodified | PSF License Version 2 |

### External corpora (not committed)

The corpus tests (`@pytest.mark.corpus`) read real mail from `$MAILHDR_CORPUS_DIR`, with one
subdirectory per corpus. They are skipped when that variable is unset. The corpora are not
committed or redistributed: they contain personal data, live malware attachments, and live
phishing URLs. Read them only through the parser. Do not open them in a mail client or browser.

All corpora were downloaded on 2026-11-27. Sizes were measured with `du -sb` after download.

| Subdirectory | Source | Files | Size on disk | Messages | License |
|---|---|---|---|---|---|
| `spamassassin/` | Apache SpamAssassin public corpus, <https://spamassassin.apache.org/old/publiccorpus/> | `20030228_easy_ham.tar.bz2`, `20030228_easy_ham_2.tar.bz2`, `20030228_hard_ham.tar.bz2`, `20030228_spam.tar.bz2`, `20030228_spam_2.tar.bz2` (6,963,337 bytes compressed), extracted in place | 40,421,796 bytes (archives plus extracted files) | 6,047 | Apache SpamAssassin public corpus terms (see `readme.html` at the source URL) |
| `nazario/` | Jose Nazario phishing corpus, <https://monkey.org/~jose/phishing/> | `phishing-2024`, `phishing-2025`, `20051114.mbox` (mbox format), plus the corpus `LICENSE.txt` | 38,317,992 bytes | 1,322 | CC BY 4.0 |
| `phishing_pot/` | [rf-peixoto/phishing_pot](https://github.com/rf-peixoto/phishing_pot), directory `email/` | The 500 highest-numbered files, `sample-12365.eml` through `sample-12864.eml`, plus the repository `LICENSE` | 21,002,545 bytes | 500 | CC BY-NC 4.0 |

To run the corpus tests after downloading the corpora:

```sh
MAILHDR_CORPUS_DIR=~/mail-corpora uv run pytest -m corpus
```

`tests/test_corpus.py` holds 1 test per corpus. Each test is skipped when its subdirectory is
absent. It runs the full analysis over every message and asserts 0 unhandled exceptions, the
message count in the table above, and a Received parse rate (parsed hops / Received headers) at
or above the mail-parser 4.12.0 baseline in `docs/evaluation.md` (spamassassin 0.9997, nazario
0.9995, phishing_pot 1.0000).

The parse results for each corpus are recorded in `docs/evaluation.md`.
