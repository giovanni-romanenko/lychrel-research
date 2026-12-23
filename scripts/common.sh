# Settings and helpers shared by the scripts. The local paths live in local.env (never committed; see .gitignore):
#   DOC      the folder with the results document (each changed version is sealed anew)
#   SECRET   the folder with the password and the plaintext copies: LOCAL ONLY
REPO=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)                      # this repository
if [ -z "${DOC:-}" ] && [ -e "$REPO/local.env" ]; then source "$REPO/local.env"; fi
: "${DOC:?set DOC in local.env}" "${SECRET:?set SECRET in local.env}"
OTS=${OTS:-$HOME/.local/bin/ots}                                          # OpenTimestamps client

# encrypt IN to OUT with the password in PASSFILE (GnuPG symmetric, AES-256, salted and iterated SHA-512 key)
gpg_encrypt() {
    gpg --batch --yes --quiet --pinentry-mode loopback --passphrase-file "$3" \
        --symmetric --cipher-algo AES256 --s2k-mode 3 --s2k-digest-algo SHA512 --s2k-count 65011712 \
        --compress-algo none -o "$2" "$1"
}

# decrypt IN with the password in PASSFILE to standard output
gpg_decrypt() {
    gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$2" --decrypt "$1"
}

# make a random password in FILE unless it exists; the password is never printed
new_password() {
    [ -s "$1" ] && return 0
    ( umask 077; mkdir -p "$(dirname "$1")"; python3 -c "import secrets; print(secrets.token_urlsafe(30))" > "$1" )
}

# stamp FILE with OpenTimestamps unless FILE.ots exists (only a hash with a random nonce leaves the machine)
ots_stamp() {
    [ -e "$1.ots" ] && return 0
    "$OTS" stamp "$1"
}
