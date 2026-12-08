#!/usr/bin/env python3
"""Refresh tests/vectors/wycheproof from C2SP/wycheproof at a pinned commit.

Usage: python3 scripts/vendor-wycheproof.py <commit> <dir with the three upstream files>
Keeps every invalid row and every flagged row, plus the first 24 plain valid rows per group, and
drops PEM/DER copies of keys. Vectors are Apache-2.0 (Wycheproof)."""
import json, sys, os
commit, src = sys.argv[1], sys.argv[2]
out = os.path.join(os.path.dirname(__file__), '..', 'tests', 'vectors', 'wycheproof')
for name in ['ecdsa_secp256k1_sha256_test.json', 'mlkem_768_test.json', 'mlkem_768_encaps_test.json']:
    d = json.load(open(os.path.join(src, name)))
    groups = []
    for g in d['testGroups']:
        g = {k: v for k, v in g.items() if k not in ('publicKeyDer', 'publicKeyPem')}
        if name.startswith('ecdsa'):
            tests = g['tests']
        else:
            plain = [t for t in g['tests'] if t['result'] == 'valid' and not t.get('flags')]
            tests = [t for t in g['tests'] if t['result'] != 'valid' or t.get('flags')] + plain[:24]
            tests.sort(key=lambda t: int(t['tcId']))
        g['tests'] = tests
        groups.append(g)
    d['testGroups'] = groups
    d['numberOfTests'] = sum(len(g['tests']) for g in groups)
    d['vendored'] = {'from': 'https://github.com/C2SP/wycheproof/blob/%s/testvectors_v1/%s' % (commit, name), 'license': 'Apache-2.0'}
    json.dump(d, open(os.path.join(out, name), 'w'), separators=(',', ':'))
    print(name, d['numberOfTests'])
