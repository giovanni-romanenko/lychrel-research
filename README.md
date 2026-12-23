# Sealed research archive

Author: Ivan Romanenko

This repository keeps research results in encrypted form - every version of the results document - with independent
proofs of the time at which each version existed. Nothing here can be read without the passwords, which the author will publish later. Once a password is
published, anyone can decrypt the files it opens and check that they are exactly the files recorded here, and that
they existed no later than the dates of their timestamps.

## What is here

| path | what it is |
|---|---|
| `results/<date_time>/results.tar.gz.gpg` | one version of the results document, packed into one archive and encrypted; a new version is added whenever the results are extended, older versions never change |
| `ledger/HASHES-<date_time>.txt` | the SHA-256 of every encrypted file of the repository at that moment |
| `ledger/HASHES-<date_time>.txt.ots` | the OpenTimestamps proof of that list: the list, and so every file whose hash it holds, existed no later than the Bitcoin block it points to |
| `open.sh` | checks everything and decrypts it, once the password is known |
| `Makefile`, `scripts/` | the tools that made all of this |

One password opens every version.

## Opening and checking everything (once the password has been published)

```sh
./open.sh                  # asks for the password
./open.sh password.txt     # or reads it from the first line of a file
```

It does three things:
1. checks that every encrypted file is the one listed in the newest ledger list;
2. checks the timestamps of the ledger lists and prints, for each file, the date no later than which it existed (the
   time of the first stamped list that holds its hash). The Bitcoin block of each proof is fetched from two public block explorers (only block numbers are sent); they must agree, the block's
   proof of work must be valid, and the proof must lead exactly to the block's merkle root;
3. decrypts and unpacks every encrypted file into `opened/`.

It needs bash, gpg (GnuPG 2.x), tar, sha256sum, and for the timestamps python3 with the OpenTimestamps library
(`pip install opentimestamps-client`). The timestamps can also be checked without it: drop a file and its `.ots`
proof on https://opentimestamps.org.

By hand, one file:

```sh
gpg --decrypt results/<date_time>/results.tar.gz.gpg | tar -xzf -
```

Encryption: GnuPG symmetric mode, AES-256 with integrity protection (MDC). The key is derived from the password with
salted and iterated SHA-512 (65,011,712 bytes hashed).
