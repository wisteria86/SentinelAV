"""Re-plan the daily-archive collection for speed: pick days by new (capped) samples per GiB downloaded.

Keeps every day already extracted (done.json) and every day already sealed on disk (cost 0), then adds days
greedily by marginal gain / size until --budget-gib of new downloads. Family caps count samples already
extracted from daily jobs; samples already in data/bazaar-train, dev samples and RMM families are excluded.
--dry-run prints the yield for several budgets without writing.
Writes data/daily/plan.json (same format as daily_select.py; the old plan is kept as plan-v1.json).
"""
import argparse
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, r'C:\Users\pc\Downloads\sqlilab\sentinelav\src')
from collect import DEV_MANIFEST, PE_TYPES, RMM  # noqa: E402
from daily_common import DAILY, FT  # noqa: E402

GIB = 2 ** 30


def main():
    from sentinelav.lab.qualification.bazaar_corpus import candidates, family_of
    ap = argparse.ArgumentParser()
    ap.add_argument('--budget-gib', type=float, default=15)
    ap.add_argument('--family-cap', type=int, default=100)
    ap.add_argument('--unlabeled-cap', type=int, default=2000)
    ap.add_argument('--dry-run', action='store_true')
    a = ap.parse_args()
    old = json.loads((DAILY / 'plan.json').read_text(encoding='utf-8'))
    done = json.loads((DAILY / 'done.json').read_text())['days'] if (DAILY / 'done.json').exists() else []
    sealed = [p.stem for p in DAILY.glob('*.sealed')]
    sizes = {d: s for d, s in json.loads((DAILY / 'day-sizes.json').read_text()).items() if s}
    dev_manifest = json.loads(DEV_MANIFEST.read_text(encoding='utf-8'))
    dev = {e['sha256'] for e in dev_manifest['entries']} | {e['sha256'] for e in dev_manifest['skipped']}
    have = {e['sha256'] for e in json.loads((FT / 'data' / 'bazaar-train' / 'manifest.json').read_text(encoding='utf-8'))['entries']}
    rows = [r for r in candidates(r'F:\SentinelAV-Work\downloads\abusech\full.csv.zip', '2026-05-01 00:00:00', '2026-11-17 00:00:00')
            if r.get('file_type_guess') in PE_TYPES and r['sha256_hash'] not in dev and family_of(r) not in RMM]
    by_day = collections.defaultdict(list)
    for r in rows:
        by_day[r['first_seen_utc'][:10]].append(r)
    old_want = {d['day']: d['want'] for d in old['days']}
    count = collections.Counter()
    plan = {}
    for d in done:  # already extracted: keep exactly as planned before
        plan[d] = old_want[d]
        for s in old_want[d]:
            count[old['meta'][s]['family']] += 1

    def cap(fam):
        return a.unlabeled_cap if fam.startswith('unlabeled-') else a.family_cap

    def gain(d, cnt):
        rows_d = sorted((r for r in by_day[d] if r['sha256_hash'] not in have), key=lambda r: r['sha256_hash'])
        c, take = collections.Counter(), []
        for r in rows_d:
            fam = family_of(r)
            if cnt[fam] + c[fam] < cap(fam):
                c[fam] += 1
                take.append(r)
        return take

    def run(budget):
        cnt, chosen, spent = count.copy(), dict(plan), 0.0
        for d in sorted(sealed):  # already downloaded: free
            if d not in chosen and d in sizes:
                t = gain(d, cnt)
                chosen[d] = [r['sha256_hash'] for r in t]
                for r in t:
                    cnt[family_of(r)] += 1
        while True:
            best = None
            for d in sizes:
                if d in chosen or d not in by_day:
                    continue
                g = len(gain(d, cnt))
                if g and (best is None or g / sizes[d] > best[0]):
                    best = (g / sizes[d], d)
            if best is None or spent + sizes[best[1]] / GIB > budget:
                break
            d = best[1]
            t = gain(d, cnt)
            chosen[d] = [r['sha256_hash'] for r in t]
            for r in t:
                cnt[family_of(r)] += 1
            spent += sizes[d] / GIB
        return chosen, spent, cnt

    if a.dry_run:
        for b in (5, 10, 15, 20, 30):
            chosen, spent, cnt = run(b)
            new = sum(len(v) for d, v in chosen.items() if d not in done)
            months = collections.Counter(d[:7] for d in chosen if d not in done)
            print(f'budget {b:>2} GiB: +{len(chosen) - len(done)} days, {spent:.1f} GiB to download, {new} new samples '
                  f'(~{spent * GIB / 4.5e6 / 60:.0f} min at 4.5 MB/s), families {len(cnt)}, months {dict(sorted(months.items()))}')
        return
    chosen, spent, cnt = run(a.budget_gib)
    (DAILY / 'plan-v1.json').write_text(json.dumps(old), encoding='utf-8')
    meta = dict(old['meta'])
    for d, want in chosen.items():
        for r in by_day[d]:
            if r['sha256_hash'] in set(want):
                meta[r['sha256_hash']] = dict(family=family_of(r), first_seen=r['first_seen_utc'], file_type=r['file_type_guess'])
    new = dict(old, days=[dict(day=d, want=sorted(chosen[d])) for d in sorted(chosen)], families=dict(cnt.most_common()), meta=meta,
               replan=dict(budget_gib=a.budget_gib, download_gib=round(spent, 2), rule='greedy new capped samples per GiB; done and sealed days kept'))
    (DAILY / 'plan.json').write_text(json.dumps(new), encoding='utf-8')
    print(len(chosen), 'days in plan;', sum(len(v) for d, v in chosen.items() if d not in done), 'samples still to extract;', f'{spent:.1f} GiB to download')


if __name__ == '__main__':
    main()
