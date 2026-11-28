#!/usr/bin/env bash
# Download the 4 external test corpora into $MAILHDR_CORPUS_DIR (default ~/mail-corpora),
# verify every file against scripts/corpora.sha256, and extract the spamassassin archives.
#
# Requires: bash, curl, tar with bzip2 support, sha256sum (GNU coreutils), seq.
# Download: 565 files, 66,493,717 bytes, from 3 hosts:
#   spamassassin  5 files    6,963,337 bytes  spamassassin.apache.org
#   nazario       4 files   38,317,892 bytes  monkey.org
#   phishing_pot  501 files 20,986,531 bytes  raw.githubusercontent.com
#   hunny         55 files     225,957 bytes  raw.githubusercontent.com
# Extracting the spamassassin archives adds 6,047 messages and 5 cmds files.
#
# A file that already exists with a non-zero size is not downloaded again. The script stops
# with a non-zero exit status if a download fails or a checksum does not match.
#
# The corpora contain personal data, live malware attachments, and live phishing URLs. They are
# read only through the parser; do not open them in a mail client or browser.

set -euo pipefail

DEST="${MAILHDR_CORPUS_DIR:-$HOME/mail-corpora}"
MANIFEST="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/corpora.sha256"

# rf-peixoto/phishing_pot commit (branch main, 2026-11-05) holding sample-12365..12864.eml.
PHISHING_POT_COMMIT=78be141545ed9e56eefb857808ac78e83eb81b81
# stalwartlabs/mail-parser commit holding the Hunny Software samples in resources/eml/legacy/.
STALWART_COMMIT=267239755e5a7a60c2a0c6eecb18c71dffbe7e95

fetch() {  # fetch URL OUTPUT
    local url=$1 out=$2
    if [[ -s "$out" ]]; then
        return
    fi
    curl --fail --silent --show-error --location --retry 3 --output "$out.part" "$url"
    mv "$out.part" "$out"
}

mkdir -p "$DEST"/{spamassassin,nazario,phishing_pot,hunny}

echo "spamassassin: 5 archives"
for name in easy_ham easy_ham_2 hard_ham spam spam_2; do
    fetch "https://spamassassin.apache.org/old/publiccorpus/20030228_${name}.tar.bz2" \
        "$DEST/spamassassin/20030228_${name}.tar.bz2"
done

echo "nazario: 3 mbox files and LICENSE.txt"
for name in phishing-2024 phishing-2025 20051114.mbox LICENSE.txt; do
    fetch "https://monkey.org/~jose/phishing/${name}" "$DEST/nazario/${name}"
done

echo "phishing_pot: 500 messages and LICENSE"
pp="https://raw.githubusercontent.com/rf-peixoto/phishing_pot/${PHISHING_POT_COMMIT}"
fetch "$pp/LICENSE" "$DEST/phishing_pot/LICENSE"
for n in $(seq 12365 12864); do
    fetch "$pp/email/sample-${n}.eml" "$DEST/phishing_pot/sample-${n}.eml"
done

echo "hunny: 54 messages and COPYING"
st="https://raw.githubusercontent.com/stalwartlabs/mail-parser/${STALWART_COMMIT}/resources/eml/legacy"
fetch "$st/COPYING" "$DEST/hunny/COPYING"
for n in $(seq -f '%03g' 0 53); do
    fetch "$st/${n}.eml" "$DEST/hunny/${n}.eml"
done

echo "verifying $(wc -l < "$MANIFEST") files against $MANIFEST"
(cd "$DEST" && sha256sum --check --quiet "$MANIFEST")

echo "extracting the spamassassin archives"
for name in easy_ham easy_ham_2 hard_ham spam spam_2; do
    if [[ ! -d "$DEST/spamassassin/$name" ]]; then
        tar --extract --bzip2 --file "$DEST/spamassassin/20030228_${name}.tar.bz2" \
            --directory "$DEST/spamassassin"
    fi
done

echo "done: $DEST"
