#!/usr/bin/env bash
# Open everything with one command, once the password is known:
#   1. check that every encrypted file is the one listed in the newest ledger list (ledger/HASHES-<date>.txt);
#   2. check the timestamps of the ledger lists, and say for every file the date no later than which it existed
#      (Bitcoin block, checked with two public block explorers - only block numbers are sent);
#   3. decrypt and unpack every encrypted file into opened/.
#
#   ./open.sh                  asks for the password
#   ./open.sh PASSWORD_FILE    reads it from the first line of PASSWORD_FILE
#
# Needs bash, gpg (GnuPG 2.x), tar, sha256sum; for step 2 python3 with the OpenTimestamps library
# (pip install opentimestamps-client) and internet access. By hand, one file:  gpg --decrypt FILE.gpg | tar -xzf -
set -euo pipefail
cd "$(dirname "$0")"
if [ $# -ge 1 ]; then
    pw=$(head -n 1 "$1")
else
    read -r -s -p "Password: " pw
    echo
fi

last=$(ls ledger/HASHES-*.txt | tail -1)
echo "1. hashes ($last):"
grep -v '^#' "$last" | sha256sum -c - | sed 's/^/   /'

echo "2. timestamps:"
python3 scripts/check_stamps.py || echo "   (see above; without the OpenTimestamps library: pip install opentimestamps-client)"

echo "3. decrypting into opened/:"
grep -v '^#' "$last" | awk '{print $2}' | while read -r f; do
    name=${f%.gpg}
    mkdir -p "opened/$(dirname "$name")"
    case "$name" in
        *.tar.gz) mkdir -p "opened/${name%.tar.gz}"
                  gpg --batch --quiet --pinentry-mode loopback --passphrase-fd 3 --decrypt "$f" 3< <(printf '%s' "$pw") \
                      | tar -xzf - -C "opened/${name%.tar.gz}"
                  echo "   $f -> opened/${name%.tar.gz}/" ;;
        *)        gpg --batch --quiet --pinentry-mode loopback --passphrase-fd 3 --decrypt "$f" 3< <(printf '%s' "$pw") \
                      > "opened/$name"
                  echo "   $f -> opened/$name" ;;
    esac
done
echo "done"
