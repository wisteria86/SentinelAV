"""Two-stage decision: final-v2 flags (>= 0.98), final-v3 confirms (>= t) -> convict; flagged but not confirmed -> review.

  python -I cascade.py select   -> chooses t on validation only (notes/v3-rules.md, cascade rule) -> notes/cascade-select.json
  python -I cascade.py evaluate -> one acceptance run at the chosen t (dev, clean REPORT, EMBER Dec-2024) -> notes/cascade-evaluation.json

Scoring is ft_common.ensemble, which equals the repository's pe_ensemble.predict_vector (checked by package.py).
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import numpy as np  # noqa: E402
from ft_common import (FT, KINDS, ORIGINAL, boosters, dump, ensemble, load_bazaar, load_bazaar_train,  # noqa: E402
                       load_booster_texts, load_calibration, load_clean, load_ember, threshold_part)

CUT_V2 = 0.98
GRID = np.round(np.arange(0.30, 0.981, 0.01), 2)
CUTS = (0.5, 0.7, 0.9, 0.95, 0.98, 0.99)


def models():
    return {n: boosters(load_booster_texts(FT / 'models' / n)) for n in ('final-v2', 'final-v3')}


def pair(m, X, kinds):
    return ensemble(m['final-v2'], X, kinds), ensemble(m['final-v3'], X, kinds)


def convict(s2, s3, t):
    return (s2 >= CUT_V2) & (s3 >= t)


def select():
    m = models()
    cal = load_calibration()
    wg = np.array([threshold_part(p) and str(p).startswith('wg:') for p in cal['product']])
    w2, w3 = pair(m, cal['X'][wg], cal['kind'][wg])
    ev = {}
    for k in KINDS:
        e = load_ember('val-2024-11-17', k)
        b = e['y'] == 0
        ev[k] = (pair(m, e['X'][b], np.full(b.sum(), k)), pair(m, e['X'][~b], np.full((~b).sum(), k)))
    tr = load_bazaar_train()
    v = tr['split'] == 'val'
    b2, b3 = pair(m, tr['X'][v], tr['kind'][v])
    limit_fa = {k: int((ev[k][0][0] >= CUT_V2).sum()) for k in KINDS}  # final-v2 alone
    rows, chosen = [], None
    for t in GRID:
        r = dict(t=float(t), winget_convicted=int(convict(w2, w3, t).sum()),
                 bazaar_val_det=round(float(convict(b2, b3, t).mean()), 4),
                 **{f'ember_{k}_fa_files': int(convict(*ev[k][0], t).sum()) for k in KINDS},
                 **{f'ember_{k}_det': round(float(convict(*ev[k][1], t).mean()), 4) for k in KINDS})
        rows.append(r)
        if chosen is None and r['winget_convicted'] <= 25 and all(r[f'ember_{k}_fa_files'] <= limit_fa[k] for k in KINDS):
            chosen = float(t)
    ref = dict(v2_alone=dict(winget=int((w2 >= CUT_V2).sum()), bazaar_val_det=round(float((b2 >= CUT_V2).mean()), 4), ember_fa_files=limit_fa),
               v3_alone=dict(winget=int((w3 >= CUT_V2).sum()), bazaar_val_det=round(float((b3 >= CUT_V2).mean()), 4)))
    dump(dict(rule='lowest t with winget held-out convicted <= 25 of %d and EMBER val FA files <= final-v2 alone' % int(wg.sum()),
              chosen_t=chosen, reference=ref, grid=rows), FT / 'notes' / 'cascade-select.json')
    print('reference', ref)
    for r in rows:
        if r['t'] in (0.3, 0.5, 0.7, 0.8, 0.9, 0.95, 0.98) or r['t'] == chosen:
            print(r)
    print('chosen t =', chosen)


def evaluate():
    t = json.loads((FT / 'notes' / 'cascade-select.json').read_text())['chosen_t']
    m = models()
    R = dict(t=t, cut_v2=CUT_V2)
    rep = load_clean('report')
    s2, s3 = pair(m, rep['X'], rep['kind'])
    c = convict(s2, s3, t)
    order = np.argsort(-np.where(c, s2, 0))[:10]
    R['clean_report'] = dict(files=int(len(s2)), v2_flagged=int((s2 >= CUT_V2).sum()), convicted=int(c.sum()),
                             v2_ge_0_9=int((s2 >= 0.9).sum()), review_band=int(((s2 >= CUT_V2) & ~c).sum()),
                             convicted_paths=[str(rep['path'][i]) for i in order if c[i]])
    dev = load_bazaar('dev')
    d2, d3 = pair(m, dev['X'], dev['kind'])
    per = {}
    for sha, a, b in zip(dev['sha256'], d2, d3):  # one decision per sample: its highest-scoring PE member under final-v2
        if sha not in per or a > per[sha][0]:
            per[sha] = (a, b)
    a = np.array([x[0] for x in per.values()]); b = np.array([x[1] for x in per.values()])
    fam = dict(zip(dev['sha256'], dev['family']))
    kinds = dict(zip(dev['sha256'], dev['kind']))
    conv = convict(a, b, t)
    R['dev'] = dict(samples=int(len(a)), v2_alone_det=round(float((a >= CUT_V2).mean()), 4), cascade_convicted=round(float(conv.mean()), 4),
                    cascade_review=round(float(((a >= CUT_V2) & ~conv).mean()), 4),
                    flagged_any=round(float((a >= CUT_V2).mean()), 4),
                    by_kind={k: dict(n=int(sum(1 for s in per if kinds[s] == k)),
                                     v2_alone=round(float(np.mean([per[s][0] >= CUT_V2 for s in per if kinds[s] == k])), 4),
                                     cascade=round(float(np.mean([per[s][0] >= CUT_V2 and per[s][1] >= t for s in per if kinds[s] == k])), 4)) for k in KINDS},
                    downgraded_families=sorted({fam[s] for s, (x, y) in per.items() if x >= CUT_V2 and y < t}))
    R['ember_test_week'] = {}
    for k in KINDS:
        e = load_ember('test-2024-12-08', k)
        e2, e3 = pair(m, e['X'], np.full(len(e['y']), k))
        cv = convict(e2, e3, t)
        R['ember_test_week'][k] = dict(benign=int((e['y'] == 0).sum()), malicious=int((e['y'] == 1).sum()),
                                       v2_alone_fa=float((e2[e['y'] == 0] >= CUT_V2).mean()), cascade_fa=float(cv[e['y'] == 0].mean()),
                                       v2_alone_det=float((e2[e['y'] == 1] >= CUT_V2).mean()), cascade_det=float(cv[e['y'] == 1].mean()),
                                       review_band_benign=int(((e2 >= CUT_V2) & ~cv)[e['y'] == 0].sum()))
    dump(R, FT / 'notes' / 'cascade-evaluation.json')
    print(json.dumps(R, indent=1, default=float))


if __name__ == '__main__':
    {'select': select, 'evaluate': evaluate}[sys.argv[1]]()
