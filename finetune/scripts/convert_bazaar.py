"""Validate guest feature rows (untrusted data) and save features/bazaar/{train,dev}.npz.

Each row must be a JSON object with a known corpus sha256, a 64-hex member digest, a
known PE kind and a base64 float32 vector of exactly 2568 finite values; anything else
is counted and dropped. Train rows whose member file also appears in dev are dropped.
"""
import argparse
import base64
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import numpy as np

import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from ft_common import FEAT, FT, KINDS

HEX64 = re.compile(r'[0-9a-f]{64}')
MANIFESTS = {'train': FT / 'data' / 'bazaar-train' / 'manifest.json', 'dev': Path(r'F:\SentinelAV-Work\datasets\bazaar\dev\manifest.json')}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('jobs', nargs='+', help='job names (sandbox/out-<job>/<job>.jsonl)')
    a = ap.parse_args()
    meta = {}
    for corpus, path in MANIFESTS.items():
        for e in json.loads(path.read_text(encoding='utf-8'))['entries']:
            meta[e['sha256']] = dict(corpus=corpus, family=e['family'], first_seen=e['first_seen'], file_type=e.get('file_type', ''))
    rows, bad, errors = {}, Counter(), Counter()
    for job in a.jobs:
        path = FT / 'sandbox' / f'out-{job}' / f'{job}.jsonl'
        with path.open(encoding='utf-8') as stream:
            for line in stream:
                if len(line) > 20000:
                    bad['oversized'] += 1; continue
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    bad['json'] += 1; continue
                if not isinstance(r, dict) or r.get('sha256') not in meta:
                    bad['unknown sample'] += 1; continue
                if 'error' in r:
                    errors[str(r['error'])[:40]] += 1; continue
                if r.get('kind') not in KINDS or not HEX64.fullmatch(str(r.get('member_sha256', ''))):
                    bad['fields'] += 1; continue
                try:
                    v = np.frombuffer(base64.b64decode(r['vector'], validate=True), dtype=np.float32)
                except (ValueError, TypeError):
                    bad['vector'] += 1; continue
                if v.shape != (2568,) or not np.isfinite(v).all():
                    bad['vector'] += 1; continue
                key = (meta[r['sha256']]['corpus'], r['member_sha256'])
                rows[key] = (r['sha256'], r['kind'], v.copy())
    dev_members = {m for (c, m) in rows if c == 'dev'}
    out = FEAT / 'bazaar'
    out.mkdir(parents=True, exist_ok=True)
    report = dict(bad=dict(bad), guest_errors=dict(errors))
    for corpus in ('train', 'dev'):
        keys = [k for k in rows if k[0] == corpus and not (corpus == 'train' and k[1] in dev_members)]
        report[f'{corpus}_dropped_as_dev_duplicate'] = sum(1 for k in rows if k[0] == corpus and corpus == 'train' and k[1] in dev_members)
        if not keys:
            continue
        sha = np.array([rows[k][0] for k in keys])
        split = np.array(['val' if int(hashlib.sha256(('ft-val:' + s).encode()).hexdigest()[:8], 16) % 10 == 0 else 'fit' for s in sha])
        np.savez(out / f'{corpus}.npz', X=np.vstack([rows[k][2] for k in keys]), kind=np.array([rows[k][1] for k in keys]),
                 sha256=sha, member_sha256=np.array([k[1] for k in keys]), family=np.array([meta[s]['family'] for s in sha]),
                 first_seen=np.array([meta[s]['first_seen'] for s in sha]), file_type=np.array([meta[s]['file_type'] for s in sha]),
                 split=split)
        report[corpus] = dict(rows=len(keys), samples=len(set(sha)), kinds=dict(Counter(rows[k][1] for k in keys)))
    print(json.dumps(report, indent=1))
    (out / 'convert-report.json').write_text(json.dumps(report, indent=1), encoding='utf-8')


if __name__ == '__main__':
    main()
