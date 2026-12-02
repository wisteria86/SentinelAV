"""Acceptance tests: original vs fine-tuned ensemble.

1. Clean REPORT half (never trained on): counts at/above cut-offs, top-20 files.
2. bazaar/dev detection per cut-off.
3. EMBER2024 newest test week (2024-12-08..14): detection and false-alarm rate per cut-off.
4. Per-type conviction cut-offs set ONLY from the clean CALIBRATE threshold part (never trained on).
Also: internal bazaar-train validation rows and calibrate threshold-part numbers.
"""
import argparse
import json
from collections import Counter
from pathlib import Path

import numpy as np

import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from ft_common import (FT, KINDS, ORIGINAL, boosters, dump, ensemble, load_bazaar, load_booster_texts, load_calibration, load_clean, load_ember,
                       rates, threshold_part)

CUTS = (0.5, 0.7, 0.9, 0.95, 0.98, 0.99)


def pick_cutoffs(scores, kinds, floor=0.98, margin=0.01):
    """Per type: the larger of the floor and (highest held-out clean calibrate score + margin), capped below 1."""
    out = {}
    for k in KINDS:
        s = scores[kinds == k]
        top = float(s.max()) if len(s) else 0.0
        out[k] = dict(cutoff=round(min(0.999, max(floor, top + margin)), 4), calibrate_threshold_files=int(len(s)), highest_clean=round(top, 6))
    return out


def by_kind_rates(scores, kinds):
    return {k: dict(n=int((kinds == k).sum()), **{str(c): v for c, v in rates(scores[kinds == k], CUTS).items()}) for k in KINDS}


def at_cutoffs(scores, kinds, cutoffs):
    hit = np.zeros(len(scores), bool)
    for k in KINDS:
        m = kinds == k
        hit[m] = scores[m] >= cutoffs[k]['cutoff']
    return hit


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--run', required=True)
    ap.add_argument('--floor', type=float, default=0.98)
    a = ap.parse_args()
    run = FT / 'models' / a.run
    models = dict(original=boosters(load_booster_texts(ORIGINAL)), finetuned=boosters(load_booster_texts(run)))
    R = dict(run=a.run)

    # Clean data
    cal, rep = load_calibration(), load_clean('report')
    held = np.array([threshold_part(p) for p in cal['product']])
    is_wg = np.array([str(p).startswith('wg:') for p in cal['product']])
    train_hashes = set(cal['sha256'][~held])
    thr = held & ~is_wg  # cut-off pool excludes winget (notes/v3-rules.md addendum); winget held-out is reported separately
    wg = held & is_wg
    rep_unseen = np.array([h not in train_hashes for h in rep['sha256']])
    clean = {}
    for name, mdl in models.items():
        s_thr = ensemble(mdl, cal['X'][thr], cal['kind'][thr])
        s_rep = ensemble(mdl, rep['X'], rep['kind'])
        clean[name] = dict(thr=s_thr, rep=s_rep)

    # 4. cut-offs from the calibrate threshold part only
    cut = {name: pick_cutoffs(clean[name]['thr'], cal['kind'][thr], a.floor) for name in models}
    R['cutoffs'] = cut

    # 1. clean report
    R['clean_report'] = {}
    for name in models:
        s = clean[name]['rep']
        hits = at_cutoffs(s, rep['kind'], cut[name])
        order = np.argsort(-s)[:20]
        R['clean_report'][name] = dict(
            files=int(len(s)), files_not_in_training=int(rep_unseen.sum()),
            at_or_above={str(c): int((s >= c).sum()) for c in CUTS},
            at_or_above_unseen_only={str(c): int((s[rep_unseen] >= c).sum()) for c in CUTS},
            rate_at_0_9=float((s >= 0.9).mean()), at_proposed_cutoffs=int(hits.sum()), max=float(s.max()),
            by_kind=by_kind_rates(s, rep['kind']),
            top20=[dict(score=round(float(s[i]), 5), kind=str(rep['kind'][i]), product=str(rep['product'][i]),
                        path=str(rep['path'][i]), in_training=bool(not rep_unseen[i])) for i in order])
        R.setdefault('clean_calibrate_threshold_part', {})[name] = dict(files=int(thr.sum()), at_or_above={str(c): int((clean[name]['thr'] >= c).sum()) for c in CUTS}, max=float(clean[name]['thr'].max()))
        if wg.any():
            sw = ensemble(models[name], cal['X'][wg], cal['kind'][wg])
            R.setdefault('winget_heldout', {})[name] = dict(
                files=int(wg.sum()), packages=len(set(cal['product'][wg].tolist())),
                at_or_above={str(c): int((sw >= c).sum()) for c in CUTS}, rate={str(c): float((sw >= c).mean()) for c in CUTS},
                at_proposed_cutoffs=int(at_cutoffs(sw, cal['kind'][wg], cut[name]).sum()), by_kind=by_kind_rates(sw, cal['kind'][wg]))

    # 2. dev
    dev = load_bazaar('dev')
    R['dev'] = {}
    for name, mdl in models.items():
        s = ensemble(mdl, dev['X'], dev['kind'])
        per_sample = {}
        for sha, v in zip(dev['sha256'], s):  # one score per sample: its highest-scoring PE member
            per_sample[sha] = max(per_sample.get(sha, 0), v)
        ss = np.array(list(per_sample.values()))
        kinds_s = {}
        for sha, k, v in zip(dev['sha256'], dev['kind'], s):
            if v >= per_sample[sha] - 1e-15:
                kinds_s[sha] = k
        kk = np.array([kinds_s[x] for x in per_sample])
        R['dev'][name] = dict(samples=len(ss), pe_rows=int(len(s)), rates={str(c): v for c, v in rates(ss, CUTS).items()},
                              at_proposed_cutoffs=float(at_cutoffs(ss, kk, cut[name]).mean()),
                              by_kind=by_kind_rates(ss, kk))
        fam = Counter(); hitf = Counter()
        famof = dict(zip(dev['sha256'], dev['family']))
        for sha, v in per_sample.items():
            fam[famof[sha]] += 1; hitf[famof[sha]] += int(v >= 0.98)
        R['dev'][name]['families_below_0_98'] = sorted(((f, n - hitf[f], n) for f, n in fam.items() if n - hitf[f] > 0), key=lambda t: -t[1])[:25]

    # internal validation (bazaar-train 'val' rows were not trained on)
    tr = load_bazaar('train')
    v = tr['split'] == 'val'
    R['bazaar_train_val'] = {name: dict(rows=int(v.sum()), rates={str(c): x for c, x in rates(ensemble(mdl, tr['X'][v], tr['kind'][v]), CUTS).items()}) for name, mdl in models.items()}

    # 3. EMBER2024 newest test week
    R['ember_test_week'] = {}
    for name, mdl in models.items():
        out = {}
        for k in KINDS:
            e = load_ember('test-2024-12-08', k)
            s = ensemble(mdl, e['X'], np.full(len(e['y']), k))
            mal, ben = s[e['y'] == 1], s[e['y'] == 0]
            from sklearn.metrics import roc_auc_score
            out[k] = dict(malicious=int(len(mal)), benign=int(len(ben)), auc=float(roc_auc_score(e['y'], s)),
                          detection={str(c): x for c, x in rates(mal, CUTS).items()},
                          false_alarm={str(c): x for c, x in rates(ben, CUTS).items()},
                          detection_at_cutoff=float((mal >= cut[name][k]['cutoff']).mean()),
                          false_alarm_at_cutoff=float((ben >= cut[name][k]['cutoff']).mean()))
        R['ember_test_week'][name] = out
    dump(R, run / 'evaluation.json')
    print(json.dumps({k: R[k] for k in ('cutoffs', 'bazaar_train_val')}, indent=1, default=float))
    for name in models:
        print(name, 'dev', R['dev'][name]['rates'], 'at cutoffs', R['dev'][name]['at_proposed_cutoffs'])
        print(name, 'clean report >=', R['clean_report'][name]['at_or_above'], 'at cutoffs', R['clean_report'][name]['at_proposed_cutoffs'], 'max', R['clean_report'][name]['max'])
        print(name, 'ember', {k: (round(v['auc'], 5), round(v['detection']['0.98'], 4), round(v['false_alarm']['0.98'], 5)) for k, v in R['ember_test_week'][name].items()})


if __name__ == '__main__':
    main()
