#!/usr/bin/env bash
# Seal the CURRENT version of the results document (DOC) as a new, dated version:
#   results/<date_time>/results.tar.gz.gpg   the document packed and encrypted with SECRET/password.txt
#   SECRET/results-<date_time>.tar.gz        the plaintext archive, kept only locally
# Older versions are never changed. Nothing is done when the document has not changed since the last version.
# The next ledger list (scripts/ledger.sh) records the new file's hash and is stamped.
set -euo pipefail
source "$(dirname "$0")/common.sh"
[ -d "$DOC" ] || { echo "no document folder: $DOC" >&2; exit 1; }
new_password "$SECRET/password.txt"
# fingerprint of the document's files (names and contents), to see whether anything changed
finger=$( cd "$(dirname "$DOC")" && find "$(basename "$DOC")" -type f -print0 | sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1 )
if [ -e "$SECRET/last-results.fingerprint" ] && [ "$(cat "$SECRET/last-results.fingerprint")" = "$finger" ]; then
    echo "the results document has not changed since the last sealed version - nothing to seal"
    exit 0
fi
when=$(date +%Y-%m-%d_%H%M%S)
dir="$REPO/results/$when"
[ -e "$dir" ] && { echo "$dir exists already - a sealed version is never overwritten" >&2; exit 1; }
mkdir -p "$dir"
plain="$SECRET/results-$when.tar.gz"
tar -C "$(dirname "$DOC")" -czf "$plain" "$(basename "$DOC")"
gpg_encrypt "$plain" "$dir/results.tar.gz.gpg" "$SECRET/password.txt"
echo "$finger" > "$SECRET/last-results.fingerprint"
echo "sealed $(date '+%Y-%m-%d %H:%M %z'): results/$when/results.tar.gz.gpg $(sha256sum < "$dir/results.tar.gz.gpg" | cut -d' ' -f1)"
