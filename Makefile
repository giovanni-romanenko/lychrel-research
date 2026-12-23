# Sealed versions of the results document, with timestamps. `make` lists the commands.
SHELL := /bin/bash
OTS ?= $(HOME)/.local/bin/ots
export OTS

.PHONY: help tools seal ledger stamp upgrade verify push sync open

help:
	@echo "make seal      seal the current results document as a new version (if it changed) + a stamped ledger list"
	@echo "make ledger   ledger/HASHES-<date>.txt: SHA-256 of every encrypted file, with its OpenTimestamps proof"
	@echo "make stamp     OpenTimestamps proof for every ledger list that has none yet"
	@echo "make upgrade   complete the pending proofs (do it a few hours after stamping)"
	@echo "make verify    the newest ledger list, test decryption with the local password, the timestamps"
	@echo "make push      commit and push to the GitHub repository"
	@echo "make sync      upgrade + seal + verify + push"
	@echo "make open      ./open.sh: check hashes and timestamps, decrypt and unpack everything into opened/"

tools:
	@command -v gpg > /dev/null || { echo "gpg is missing"; exit 1; }
	@test -x "$(OTS)" || { echo "OpenTimestamps client missing: pip install --user opentimestamps-client"; exit 1; }

seal: tools
	scripts/seal-results.sh
	scripts/ledger.sh

ledger: tools
	scripts/ledger.sh

stamp: tools
	scripts/stamp.sh

upgrade: tools
	scripts/upgrade.sh

verify: tools
	scripts/verify.sh

push:
	scripts/push.sh

sync: upgrade seal verify push

open:
	./open.sh
