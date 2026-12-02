"""Model selection on VALIDATION data only (never dev, clean REPORT, or the EMBER test week).

Validation sets:
  - clean CALIBRATE threshold part (30% of calibrate products, never trained on)
  - EMBER2024 test week 2024-11-17..23 (outside the published training data; not the reported newest test week)
  - bazaar-train 'val' rows (10% of training samples, not trained on)
Each config trains all four members (train.py) into models/sweep-<name>, then is scored.
"""
import json
import subprocess
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np  # noqa: E402
from ft_common import FT, KINDS, ORIGINAL, boosters, dump, ensemble, load_bazaar, load_booster_texts, load_calibration, load_clean, load_ember, threshold_part  # noqa: E402

PY = sys.executable
CONFIGS = {
    'A': dict(w_mal=6, w_clean=6, lr=0.05),
    'B': dict(w_mal=4, w_clean=15, lr=0.05),
    'C': dict(w_mal=4, w_clean=15, lr=0.03),
    'D': dict(w_mal=3, w_clean=25, lr=0.05),
    'E': dict(w_mal=6, w_clean=25, lr=0.03),
    'F': dict(w_mal=2, w_clean=15, lr=0.03),
}


def metrics(models, data):
    cal, ev, bz = data
    s = ensemble(models, cal['X'], cal['kind'])
    out = dict(clean_thr_ge_0_9=int((s >= 0.9).sum()), clean_thr_ge_0_5=int((s >= 0.5).sum()), clean_thr_max=round(float(s.max()), 4))
    for k in KINDS:
        e = ev[k]
        se = ensemble(models, e['X'], np.full(len(e['y']), k))
        out[f'ember_{k}_fa98'] = round(float((se[e['y'] == 0] >= 0.98).mean()), 5)
        out[f'ember_{k}_fa90'] = round(float((se[e['y'] == 0] >= 0.9).mean()), 5)
        out[f'ember_{k}_det98'] = round(float((se[e['y'] == 1] >= 0.98).mean()), 4)
    sb = ensemble(models, bz['X'], bz['kind'])
    out['bazaar_val_det98'] = round(float((sb >= 0.98).mean()), 4)
    out['bazaar_val_det90'] = round(float((sb >= 0.9).mean()), 4)
    return out


def main():
    names = sys.argv[1:] or list(CONFIGS)
    cal = load_calibration()
    thr = np.array([threshold_part(p) for p in cal['product']])
    cal = dict(X=cal['X'][thr], kind=cal['kind'][thr])
    ev = {k: load_ember('val-2024-11-17', k) for k in KINDS}
    tr = load_bazaar('train')
    v = tr['split'] == 'val'
    bz = dict(X=tr['X'][v], kind=tr['kind'][v])
    data = (cal, ev, bz)
    results = {'original': metrics(boosters(load_booster_texts(ORIGINAL)), data)}
    print('original', results['original'], flush=True)
    for name in names:
        c = CONFIGS[name]
        run = 'sweep-' + name
        if not (FT / 'models' / run / 'EMBER2024_PE.model').exists() or c.get('retrain'):
          for members, rounds in (('Win32,Win64,Dot_Net', 110), ('PE', 160)):
            subprocess.run([PY, '-I', str(FT / 'scripts' / 'train.py'), '--run', run, '--members', members, '--rounds', str(rounds),
                            '--w-mal', str(c['w_mal']), '--w-clean', str(c['w_clean']), '--lr', str(c['lr'])],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        results[name] = dict(config=c, **metrics(boosters(load_booster_texts(FT / 'models' / run)), data))
        print(name, results[name], flush=True)
    path = FT / 'notes' / 'selection.json'
    old = json.loads(path.read_text()) if path.exists() else {}
    old.update(results)
    dump(old, path)


if __name__ == '__main__':
    main()
