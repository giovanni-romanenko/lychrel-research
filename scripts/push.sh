#!/usr/bin/env bash
# Commit everything of this repository (the message is the commit's number) and push it to its GitHub remote. Plaintext and passwords are kept out by
# .gitignore and never lie in this folder anyway.
set -euo pipefail
source "$(dirname "$0")/common.sh"
cd "$REPO"
git remote get-url origin > /dev/null 2>&1 || { echo "no remote 'origin' yet: git remote add origin <url of the private repository>" >&2; exit 1; }
git add -A
# commit messages are just their number: 1, 2, 3, ...
git diff --cached --quiet || git commit -q -m "$(( $(git rev-list --count HEAD 2>/dev/null || echo 0) + 1 ))"
git push -q origin HEAD
git log -1 --format='pushed: %h %s'
