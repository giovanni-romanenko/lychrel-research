#!/usr/bin/env bash
# Complete the pending OpenTimestamps proofs of the ledger. A proof is "pending" right after stamping; once the
# calendars have put it into a Bitcoin block (usually within a few hours) this writes the full path to that block.
set -uo pipefail
source "$(dirname "$0")/common.sh"
for t in "$REPO"/ledger/*.ots; do
    if [ -e "$t" ]; then "$OTS" upgrade "$t" 2>&1 | sed "s|^|  ${t#$REPO/}: |"; fi
done
exit 0
