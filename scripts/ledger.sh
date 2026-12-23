#!/usr/bin/env bash
# THE LEDGER - the one place for hashes and timestamps:
#   ledger/HASHES-<date_time>.txt      SHA-256 of every encrypted file of this repository at that moment
#   ledger/HASHES-<date_time>.txt.ots  its OpenTimestamps proof
# A file whose hash is in a stamped list existed no later than the time of that list's stamp.
# Nothing is written when the list would be the same as the last one.
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$REPO"
mkdir -p ledger
when=$(date +%Y-%m-%d_%H%M%S)
new=$(mktemp)
trap 'rm -f "$new"' EXIT
find . -name '*.gpg' -not -path './.git/*' -not -path './opened/*' -print0 | sort -z | xargs -0 -r sha256sum \
    | sed 's| \./| |' > "$new"
last=$(ls ledger/HASHES-*.txt 2>/dev/null | tail -1 || true)
if [ -n "$last" ] && cmp -s <(grep -v '^#' "$last") "$new"; then
    echo "ledger unchanged since $last"
    exit 0
fi
out="ledger/HASHES-$when.txt"
[ -e "$out" ] && { echo "$out exists already - a stamped file is never overwritten" >&2; exit 1; }
{
    echo "# SHA-256 of every encrypted file of this repository, $(date '+%Y-%m-%d %H:%M %z')."
    echo "# Check: grep -v '^#' $out | sha256sum -c -     Timestamp: $out.ots"
    cat "$new"
} > "$out"
ots_stamp "$out"
echo "ledger: $out ($(wc -l < "$new") files), stamped"
