"""Apply the v3 selection rule (notes/v3-rules.md incl. addendum) to the sweep models. Validation data only.

Per model: non-winget held-out clean files >=0.9 and >=0.5; winget held-out files >=0.98; EMBER val false alarms at
0.98 as file counts per type; MalwareBazaar val det@0.98 (train + daily 'val' rows). Writes notes/selection-v3.json.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import numpy as np  # noqa: E402
from ft_common import FT, KINDS, ORIGINAL, boosters, dump, ensemble, load_bazaar_train, load_booster_texts, load_calibration, load_ember, threshold_part  # noqa: E402


def main():
    cal = load_calibration()
    held = np.array([threshold_part(p) for p in cal['product']])
    wg = np.array([str(p).startswith('wg:') for p in cal['product']])
    pool, wpool = held & ~wg, held & wg
    ev = {k: load_ember('val-2024-11-17', k) for k in KINDS}
    tr = load_bazaar_train()
    v = tr['split'] == 'val'
    names = [('original', ORIGINAL), ('final-v2', FT / 'models' / 'final-v2')] + \
            [(f'W{i}', FT / 'models' / f'v3-W{i}') for i in range(6) if (FT / 'models' / f'v3-W{i}' / 'EMBER2024_PE.model').exists()]
    res = {}
    for name, folder in names:
        m = boosters(load_booster_texts(folder))
        s = ensemble(m, cal['X'][pool], cal['kind'][pool])
        sw = ensemble(m, cal['X'][wpool], cal['kind'][wpool])
        r = dict(clean_ge_0_9=int((s >= .9).sum()), clean_ge_0_5=int((s >= .5).sum()), clean_max=round(float(s.max()), 4),
                 winget_ge_0_98=int((sw >= .98).sum()), winget_ge_0_9=int((sw >= .9).sum()), winget_files=int(wpool.sum()))
        for k in KINDS:
            e = ev[k]
            se = ensemble(m, e['X'], np.full(len(e['y']), k))
            r[f'ember_{k}_fa98_files'] = int((se[e['y'] == 0] >= .98).sum())
        sb = ensemble(m, tr['X'][v], tr['kind'][v])
        r['bazaar_val_det98'] = round(float((sb >= .98).mean()), 4)
        r['bazaar_val_rows'] = int(v.sum())
        res[name] = r
        print(name, r, flush=True)
    base = res['final-v2']
    ok = {}
    for name, r in res.items():
        if not name.startswith('W'):
            continue
        ok[name] = (all(r[f'ember_{k}_fa98_files'] <= base[f'ember_{k}_fa98_files'] + 1 for k in KINDS)
                    and r['clean_ge_0_9'] <= base['clean_ge_0_9'] and r['winget_ge_0_98'] <= base['winget_ge_0_98'])
    eligible = [n for n in ok if ok[n]]
    choice = None
    if eligible:
        best = max(res[n]['bazaar_val_det98'] for n in eligible)
        near = [n for n in eligible if res[n]['bazaar_val_det98'] >= best - 0.005]
        choice = min(near, key=lambda n: (res[n]['clean_ge_0_5'], -res[n]['bazaar_val_det98']))
    dump(dict(results=res, eligible=ok, choice=choice), FT / 'notes' / 'selection-v3.json')
    print('eligible', ok, 'choice', choice)


if __name__ == '__main__':
    main()
