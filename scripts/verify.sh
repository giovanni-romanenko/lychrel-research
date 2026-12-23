#!/usr/bin/env bash
# Check everything, locally:
#   - the newest ledger list holds every encrypted file of the repository, with the right hash;
#   - every sealed version decrypts with the local password, to exactly its plaintext kept in SECRET;
#   - the timestamps of the ledger lists (scripts/check_stamps.py --offline: whether each is complete or pending).
set -uo pipefail
source "$(dirname "$0")/common.sh"
cd "$REPO"
bad=0
ok()   { echo "  ok    $*"; }
fail() { echo "  FAIL  $*"; bad=1; }

echo "the ledger:"
last=$(ls ledger/HASHES-*.txt 2>/dev/null | tail -1 || true)
if [ -z "$last" ]; then
    fail "no ledger list (make ledger)"
else
    grep -v '^#' "$last" | sha256sum --quiet -c - && ok "$last: every listed file matches" || fail "$last"
    listed=$(grep -v '^#' "$last" | awk '{print $2}' | sort)
    present=$(find . -name '*.gpg' -not -path './.git/*' -not -path './opened/*' | sed 's|^\./||' | sort)
    [ "$listed" = "$present" ] && ok "$last lists every encrypted file" || fail "$last does not list every encrypted file (make ledger)"
fi

echo "decryption with the local password:"
for f in results/*/results.tar.gz.gpg; do
    [ -e "$f" ] || continue
    when=$(basename "$(dirname "$f")")
    if [ -e "$SECRET/results-$when.tar.gz" ]; then
        [ "$(gpg_decrypt "$f" "$SECRET/password.txt" | sha256sum)" = "$(sha256sum < "$SECRET/results-$when.tar.gz")" ] \
            && ok "$f decrypts to the sealed plaintext" || fail "$f"
    else
        gpg_decrypt "$f" "$SECRET/password.txt" | tar -tzf - > /dev/null && ok "$f" || fail "$f"
    fi
done

echo "timestamps:"
python3 "$REPO/scripts/check_stamps.py" --offline || bad=1
[ $bad = 0 ] && echo "everything checks" || echo "SOMETHING FAILED"
exit $bad
