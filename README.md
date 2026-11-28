# mailhdr

Offline email header analyzer for forensic review of `.eml` and mbox files. It reports the
Received-chain hops, the SPF/DKIM/DMARC results recorded in the headers (not re-verified), the
parsed address headers, and extracted IOCs, as a terminal text report or JSON Lines. It makes no
DNS, HTTP, or socket connections. It parses and saves header data only and determines no
anomalies; that is left to the program that reads its output.

Status: under development. Phases 0 to 5 of `PLAN.md` are complete (evaluation, data model,
`.eml`/mbox loader, Received-header hop parsing, parsing of the recorded
Authentication-Results, ARC, Received-SPF, and DKIM-Signature headers, address-header parsing,
IOC extraction, and the text and JSON Lines output formats). Phase 6 (install and usage
documentation, corpus tests, end-to-end verification) remains.

## License

MIT. See `LICENSE`. The third-party files under `tests/fixtures/thirdparty/` keep their upstream
licenses (Apache-2.0 and PSF License Version 2); see `tests/fixtures/thirdparty/ATTRIBUTION.md`.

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
MAILHDR_CORPUS_DIR=~/mail-corpora uv run pytest
```

No corpus test reads these 3 corpora yet. Those tests are planned for Phase 6.

The parse results for each corpus are recorded in `docs/evaluation.md`.
