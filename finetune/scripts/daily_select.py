"""Choose the days to download and, per day, which Windows PE samples the guest may open.

From the abuse.ch full export (first seen 2026-05-01 .. 2026-11-16, Windows PE exe/dll):
  - exclude every dev sha256 (entries + skipped) and the RMM families (same list as collect.py)
  - exclude samples already in data/bazaar-train (already extracted)
  - days: --days evenly spaced over the window (seeded), each day's archive taken whole
  - caps over all chosen days: --family-cap per family, --unlabeled-cap for unlabeled
Writes data/daily/plan.json: {days: [{day, want: [sha256...]}], families, counts}.
bazaar-holdout is never read; days on/after 2026-11-17 are impossible.
"""
import argparse
import collections
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, r'C:\Users\pc\Downloads\sqlilab\sentinelav\src')
from collect import DEV_MANIFEST, PE_TYPES, RMM  # noqa: E402
from daily_common import DAILY, FT  # noqa: E402


def main():
    from sentinelav.lab.qualification.bazaar_corpus import candidates, family_of
    ap = argparse.ArgumentParser()
    ap.add_argument('--export', default=r'F:\SentinelAV-Work\downloads\abusech\full.csv.zip')
    ap.add_argument('--days', type=int, default=45)
    ap.add_argument('--family-cap', type=int, default=100)
    ap.add_argument('--unlabeled-cap', type=int, default=2000)
    ap.add_argument('--seed', type=int, default=20261113)
    a = ap.parse_args()
    dev_manifest = json.loads(DEV_MANIFEST.read_text(encoding='utf-8'))
    dev = {e['sha256'] for e in dev_manifest['entries']} | {e['sha256'] for e in dev_manifest['skipped']}
    have = {e['sha256'] for e in json.loads((FT / 'data' / 'bazaar-train' / 'manifest.json').read_text(encoding='utf-8'))['entries']}
    rows = [r for r in candidates(a.export, '2026-05-01 00:00:00', '2026-11-17 00:00:00')
            if r.get('file_type_guess') in PE_TYPES and r['sha256_hash'] not in dev and r['sha256_hash'] not in have
            and family_of(r) not in RMM]
    by_day = collections.defaultdict(list)
    for r in rows:
        by_day[r['first_seen_utc'][:10]].append(r)
    all_days = sorted(by_day)
    rng = random.Random(a.seed)
    step = len(all_days) / a.days
    days = sorted({all_days[min(len(all_days) - 1, int(i * step + rng.random() * step))] for i in range(a.days)})
    pool = [r for d in days for r in by_day[d]]
    rng.shuffle(pool)
    count, want = collections.Counter(), collections.defaultdict(list)
    for r in pool:
        fam = family_of(r)
        cap = a.unlabeled_cap if fam.startswith('unlabeled-') else a.family_cap
        if count[fam] < cap:
            count[fam] += 1
            want[r['first_seen_utc'][:10]].append(r['sha256_hash'])
    plan = dict(seed=a.seed, family_cap=a.family_cap, unlabeled_cap=a.unlabeled_cap, export=a.export,
                excluded=dict(dev=len(dev), already_have=len(have), rmm=sorted(RMM)),
                days=[dict(day=d, want=sorted(want[d])) for d in days], families=dict(count.most_common()),
                meta={r['sha256_hash']: dict(family=family_of(r), first_seen=r['first_seen_utc'], file_type=r['file_type_guess'])
                      for d in days for r in by_day[d] if r['sha256_hash'] in set(want[d])})
    DAILY.mkdir(parents=True, exist_ok=True)
    (DAILY / 'plan.json').write_text(json.dumps(plan), encoding='utf-8')
    print(len(days), 'days;', sum(len(v) for v in want.values()), 'samples;', len(count), 'families;',
          'unlabeled', sum(v for k, v in count.items() if k.startswith('unlabeled-')))
    print(count.most_common(15))


if __name__ == '__main__':
    main()
