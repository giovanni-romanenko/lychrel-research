#!/usr/bin/env bash
# OpenTimestamps proof for every ledger list that has none yet.
set -euo pipefail
source "$(dirname "$0")/common.sh"
for f in "$REPO"/ledger/HASHES-*.txt; do
    [ -e "$f" ] && ots_stamp "$f"
done
