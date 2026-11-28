# Third-party test fixtures

These files are copied unmodified from upstream test suites, for use as regression fixtures for
real-world and malformed headers. Each keeps its upstream license.

| File | Upstream path | License |
|---|---|---|
| `mailparser_mail_malformed_1.eml` | SpamScope/mail-parser `tests/mails/mail_malformed_1` (branch `develop`) | Apache-2.0 |
| `mailparser_mail_malformed_2.eml` | SpamScope/mail-parser `tests/mails/mail_malformed_2` | Apache-2.0 |
| `mailparser_mail_test_8.eml` | SpamScope/mail-parser `tests/mails/mail_test_8` | Apache-2.0 |
| `mailparser_mail_test_9.eml` | SpamScope/mail-parser `tests/mails/mail_test_9` | Apache-2.0 |
| `mailparser_mail_test_17.eml` | SpamScope/mail-parser `tests/mails/mail_test_17` | Apache-2.0 |
| `cpython_msg_16.eml` | python/cpython `Lib/test/test_email/data/msg_16.txt` (branch `main`) | PSF License Version 2 |
| `cpython_msg_25.eml` | python/cpython `Lib/test/test_email/data/msg_25.txt` | PSF License Version 2 |
| `stalwart_received.json` | stalwartlabs/mail-parser `resources/received.json` (commit `267239755e5a7a60c2a0c6eecb18c71dffbe7e95`) | MIT (upstream: Apache-2.0 OR MIT); `LICENSES/stalwart-mail-parser-MIT.txt` |
| `stalwart_date.json` | stalwartlabs/mail-parser `resources/date.json` (same commit) | MIT (upstream: Apache-2.0 OR MIT); `LICENSES/stalwart-mail-parser-MIT.txt` |
| `stalwart_address.json` | stalwartlabs/mail-parser `resources/address.json` (same commit) | MIT (upstream: Apache-2.0 OR MIT); `LICENSES/stalwart-mail-parser-MIT.txt` |
| `gmime_authentication_results_vectors.tsv` | jstedfast/gmime `tests/data/authentication-results/vectors.tsv` (commit `2e7d42c5c6cb0e7e6acab4df0787a06acde36b08`); inputs derived from MimeKit `UnitTests/Cryptography/AuthenticationResultsTests.cs` | MIT, © .NET Foundation and Contributors (license text in the file header); `LICENSES/mimekit-MIT.txt` |

SHA-256 of the vector files:

```
bccf6cef3262cbd44be1b470bf30ed049c27c0edded528fc325e0d527047e2a1  stalwart_received.json
5e703cd54e2429063690280fa215e954c25481867f7f0d43f9f348376cb7964d  stalwart_date.json
fb247c106f28a2fe5391293f4fe6c3ddca85bde6f4caa0ba12a44fd9fa33e99c  stalwart_address.json
a8b247dfcfaae8f5cf281a2f8184a92a9fbf74465893839a07faa563ec1cc749  gmime_authentication_results_vectors.tsv
```

mail-parser: Copyright Fedele Mantuano, https://github.com/SpamScope/mail-parser,
licensed under the Apache License, Version 2.0 (https://www.apache.org/licenses/LICENSE-2.0).

CPython: Copyright Python Software Foundation, https://github.com/python/cpython,
licensed under the PSF License Agreement (https://docs.python.org/3/license.html).

stalwartlabs/mail-parser: Copyright 2020 Stalwart Labs LLC, https://github.com/stalwartlabs/mail-parser,
dual-licensed Apache-2.0 OR MIT; used here under the MIT license
(`LICENSES/stalwart-mail-parser-MIT.txt`).

GMime / MimeKit: the Authentication-Results vectors are derived from MimeKit test inputs,
Copyright (c) 2013-2026 .NET Foundation and Contributors, https://github.com/jstedfast/MimeKit,
licensed under the MIT license (`LICENSES/mimekit-MIT.txt`). GMime itself
(https://github.com/jstedfast/gmime) is LGPL-2.1; no GMime code is copied.
