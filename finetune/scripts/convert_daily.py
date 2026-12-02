"""Validate guest rows from daily-archive jobs (untrusted data) and save features/bazaar/daily.npz.

Same row checks as convert_bazaar.py: the sha256 must be in data/daily/plan.json, the member digest must
equal it (the guest verified the bytes), the kind must be known and the vector 2568 finite float32 values.
Rows whose sha256 is a dev sample, or whose member is a dev member or already in features/bazaar/train.npz,
are dropped. Split 'val' = sha256('ft-val:'+sha) % 10 == 0, exactly as for the per-sample training set.
Usage: python -I convert_daily.py daily1 daily2 ...
"""
import base64
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent))
from collect import DEV_MANIFEST  # noqa: E402
from ft_common import FEAT, FT, KINDS, load_npz  # noqa: E402

HEX64 = re.compile(r'[0-9a-f]{64}')


def main():
    plan = json.loads((FT / 'data' / 'daily' / 'plan.json').read_text(encoding='utf-8'))
    meta = plan['meta']
    dev_manifest = json.loads(DEV_MANIFEST.read_text(encoding='utf-8'))
    dev = {e['sha256'] for e in dev_manifest['entries']} | {e['sha256'] for e in dev_manifest['skipped']}
    old = load_npz(FEAT / 'bazaar' / 'dev.npz')
    dev |= set(old['member_sha256'].tolist())
    have = set(load_npz(FEAT / 'bazaar' / 'train.npz')['member_sha256'].tolist())
    rows, bad, errors, dropped = {}, Counter(), Counter(), Counter()
    for job in sys.argv[1:]:
        with (FT / 'sandbox' / f'out-{job}' / f'{job}.jsonl').open(encoding='utf-8') as stream:
            for line in stream:
                if len(line) > 20000:
                    bad['oversized'] += 1; continue
                try:
                    r = json.loads(line)
                except json.JSONDecodeError:
                    bad['json'] += 1; continue
                if not isinstance(r, dict):
                    bad['fields'] += 1; continue
                if 'error' in r:
                    errors[str(r['error'])[:40]] += 1; continue
                s = r.get('sha256')
                if s not in meta or r.get('member_sha256') != s or r.get('kind') not in KINDS:
                    bad['unknown or fields'] += 1; continue
                try:
                    v = np.frombuffer(base64.b64decode(r['vector'], validate=True), dtype=np.float32)
                except (ValueError, TypeError, KeyError):
                    bad['vector'] += 1; continue
                if v.shape != (2568,) or not np.isfinite(v).all():
                    bad['vector'] += 1; continue
                if s in dev:
                    dropped['dev'] += 1; continue
                if s in have:
                    dropped['already in train'] += 1; continue
                rows[s] = (r['kind'], v.copy())
    keys = sorted(rows)
    split = np.array(['val' if int(hashlib.sha256(('ft-val:' + s).encode()).hexdigest()[:8], 16) % 10 == 0 else 'fit' for s in keys])
    np.savez(FEAT / 'bazaar' / 'daily.npz', X=np.vstack([rows[s][1] for s in keys]), kind=np.array([rows[s][0] for s in keys]),
             sha256=np.array(keys), member_sha256=np.array(keys), family=np.array([meta[s]['family'] for s in keys]),
             first_seen=np.array([meta[s]['first_seen'] for s in keys]), file_type=np.array([meta[s]['file_type'] for s in keys]),
             split=split)
    report = dict(jobs=sys.argv[1:], rows=len(keys), kinds=dict(Counter(rows[s][0] for s in keys)), split=dict(Counter(split.tolist())),
                  families=len({meta[s]['family'] for s in keys}), bad=dict(bad), guest_errors=dict(errors), dropped=dict(dropped))
    (FEAT / 'bazaar' / 'convert-daily-report.json').write_text(json.dumps(report, indent=1), encoding='utf-8')
    print(json.dumps(report, indent=1))


if __name__ == '__main__':
    main()
