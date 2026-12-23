#!/usr/bin/env bash
# OpenTimestamps proof for every ledger list that has none yet.
set -euo pipefail
source "$(dirname "$0")/common.sh"
for f in "$REPO"/ledger/HASHES-*.txt; do
    if [ -e "$f" ]; then ots_stamp "$f"; fi
done
exit 0
