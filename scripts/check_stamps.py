"""Check the timestamps of the ledger and say, for every encrypted file, by when it existed.

The ledger lists (ledger/HASHES-<date_time>.txt) hold the SHA-256 of every encrypted file; each list has an
OpenTimestamps proof (.ots). For each proof: it must belong to its list. A complete proof ends in a Bitcoin block; the
header of that block is fetched from two public block explorers (only the block number is sent), the two must agree,
the header's proof of work must be valid, and the proof's path must arrive exactly at the header's merkle root. Then
the list - and every file whose hash it holds - existed no later than that block's time. A pending proof is not in a
block yet (that takes a few hours after stamping; 'make upgrade' completes it).

    python3 scripts/check_stamps.py [--offline]      (--offline: no block explorers, only what the proofs claim)
Needs the OpenTimestamps library: pip install opentimestamps-client"""
import datetime
import hashlib
import os
import sys
import urllib.request


def _ripemd160(data):
    """Pure-Python RIPEMD-160, for proofs that use it on systems whose OpenSSL no longer provides it."""
    rol = lambda x, n: ((x << n) | (x >> (32 - n))) & 0xffffffff
    KL = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    KR = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
    RL = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
          3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
          4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13]
    RR = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
          15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
          12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11]
    SL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
          11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
          9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6]
    SR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
          9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
          8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11]

    def f(j, x, y, z):
        if j < 16:
            r = x ^ y ^ z
        elif j < 32:
            r = (x & y) | (~x & z)
        elif j < 48:
            r = (x | ~y) ^ z
        elif j < 64:
            r = (x & z) | (y & ~z)
        else:
            r = x ^ (y | ~z)
        return r & 0xffffffff
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    msg = bytearray(data) + b'\x80'
    while len(msg) % 64 != 56:
        msg.append(0)
    msg += ((8 * len(data)) & 0xffffffffffffffff).to_bytes(8, 'little')
    for off in range(0, len(msg), 64):
        X = [int.from_bytes(msg[off + 4 * i:off + 4 * i + 4], 'little') for i in range(16)]
        al, bl, cl, dl, el = h
        ar, br, cr, dr, er = h
        for j in range(80):
            t = (rol((al + f(j, bl, cl, dl) + X[RL[j]] + KL[j // 16]) & 0xffffffff, SL[j]) + el) & 0xffffffff
            al, el, dl, cl, bl = el, dl, rol(cl, 10), bl, t
            t = (rol((ar + f(79 - j, br, cr, dr) + X[RR[j]] + KR[j // 16]) & 0xffffffff, SR[j]) + er) & 0xffffffff
            ar, er, dr, cr, br = er, dr, rol(cr, 10), br, t
        h = [(h[1] + cl + dr) & 0xffffffff, (h[2] + dl + er) & 0xffffffff, (h[3] + el + ar) & 0xffffffff,
             (h[4] + al + br) & 0xffffffff, (h[0] + bl + cr) & 0xffffffff]
    return b''.join(x.to_bytes(4, 'little') for x in h)


_hashlib_new = hashlib.new


def _new(name, data=b'', **kw):
    try:
        return _hashlib_new(name, data, **kw)
    except ValueError:
        if name.lower() != 'ripemd160':
            raise

        class _R:
            def __init__(self, d):
                self.d = bytes(d)

            def digest(self):
                return _ripemd160(self.d)
        return _R(data)


hashlib.new = _new
assert _ripemd160(b'').hex() == '9c1185a5c5e9fc54612808977ee8f548b2258d31'
assert _ripemd160(b'abc').hex() == '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'

from bitcoin.core import CBlockHeader
from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
from opentimestamps.core.serialize import StreamDeserializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPLORERS = ['https://blockstream.info/api', 'https://mempool.space/api']


def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'ots-check'})
    return urllib.request.urlopen(req, timeout=30).read().decode().strip()


def header_at(height, cache={}):
    if height in cache:
        return cache[height]
    raws = []
    for base in EXPLORERS:
        block_hash = fetch(f'{base}/block-height/{height}')
        raws.append(fetch(f'{base}/block/{block_hash}/header'))
    if len(set(raws)) != 1:
        raise RuntimeError(f'the block explorers disagree about block {height}')
    header = CBlockHeader.deserialize(bytes.fromhex(raws[0]))
    exponent, mantissa = header.nBits >> 24, header.nBits & 0xffffff
    target = mantissa * 256 ** (exponent - 3)
    if not target < 2 ** 224 or int.from_bytes(header.GetHash(), 'little') > target:
        raise RuntimeError(f'block {height}: the header has no valid proof of work')
    cache[height] = header
    return header


def check_list(path, offline):
    """(status, when, block) for one ledger list: status ok / pending / claimed / FAIL"""
    with open(path + '.ots', 'rb') as fd:
        dtf = DetachedTimestampFile.deserialize(StreamDeserializationContext(fd))
    if dtf.file_digest != hashlib.sha256(open(path, 'rb').read()).digest():
        return 'FAIL', 'the proof is not for this list', None
    blocks, pending, errors = [], 0, []
    for msg, att in dtf.timestamp.all_attestations():
        if isinstance(att, BitcoinBlockHeaderAttestation):
            if offline:
                blocks.append((None, att.height))
                continue
            try:
                blocks.append((att.verify_against_blockheader(msg, header_at(att.height)), att.height))
            except Exception as e:
                errors.append(f'block {att.height}: {e}')
        elif isinstance(att, PendingAttestation):
            pending += 1
    good = [b for b in blocks if b[0] is not None]
    if good:
        t, h = min(good)
        return 'ok', datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime('%Y-%m-%d %H:%M UTC'), h
    if blocks:
        return 'claimed', None, min(h for _, h in blocks)
    if errors:
        return 'FAIL', '; '.join(errors), None
    if pending:
        return 'pending', None, None
    return 'FAIL', 'no attestation', None


def main(offline):
    lists = sorted(os.path.join(REPO, 'ledger', f) for f in os.listdir(os.path.join(REPO, 'ledger'))
                   if f.startswith('HASHES-') and f.endswith('.txt')) if os.path.isdir(os.path.join(REPO, 'ledger')) else []
    bad = 0
    status = {}
    for path in lists:
        name = os.path.relpath(path, REPO)
        if not os.path.exists(path + '.ots'):
            print(f'  FAIL  {name}: no timestamp')
            bad = 1
            continue
        st, when, block = check_list(path, offline)
        status[path] = (st, when, block)
        if st == 'ok':
            print(f'  ok    {name}: existed no later than {when} (Bitcoin block {block})')
        elif st == 'claimed':
            print(f'  ok    {name}: the proof claims Bitcoin block {block} (not checked: --offline)')
        elif st == 'pending':
            print(f'  wait  {name}: pending - not in a Bitcoin block yet (make upgrade, a few hours after stamping)')
        else:
            print(f'  FAIL  {name}: {when}')
            bad = 1
    # every encrypted file: the earliest list that holds its present hash
    files = sorted(os.path.relpath(os.path.join(r, f), REPO) for r, ds, fs in os.walk(REPO)
                   if '.git' not in r and 'opened' not in r for f in fs if f.endswith('.gpg'))
    if files:
        print('  every encrypted file:')
    for f in files:
        h = hashlib.sha256(open(os.path.join(REPO, f), 'rb').read()).hexdigest()
        first = next((p for p in lists if f'{h}  {f}' in open(p).read().splitlines()), None)
        if first is None:
            print(f'    FAIL  {f}: in no ledger list (make ledger)')
            bad = 1
            continue
        st, when, block = status.get(first, ('FAIL', None, None))
        tail = (f'existed no later than {when}' if st == 'ok' else 'its list claims Bitcoin block %s' % block
                if st == 'claimed' else 'its list is not in a Bitcoin block yet' if st == 'pending' else 'its list FAILED')
        print(f'    {f}: first listed in {os.path.relpath(first, REPO)} - {tail}')
    return bad


if __name__ == '__main__':
    sys.exit(main('--offline' in sys.argv))
