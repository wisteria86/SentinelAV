"""Validation-only sweep for final-v2: tree budget (rounds) x EMBER replay settings. Base: config G + all clean sources.

Each config is trained into models/v2-<name>, slimmed (slim.py; original trees byte-identical, predictions bit-identical),
size-checked against the loader budget, and scored on VALIDATION data only (never dev, REPORT or the Dec-2024 week).
Results: notes/validation-v2.json
"""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np  # noqa: E402
from ft_common import (FT, KINDS, MEMBERS, ORIGINAL, TEXT_LIMIT_MEMBER, TEXT_LIMIT_TOTAL, boosters, dump, ensemble,  # noqa: E402
                       load_bazaar, load_booster_texts, load_calibration, load_clean, load_ember, threshold_part)
from select_config import metrics  # noqa: E402

PY = sys.executable
BASE = dict(w_mal=4, w_clean=25, lr=0.03)
CONFIGS = {
    'V0': dict(spec=110, pe=160, replay_scale=1.0, w_replay_benign=1.0),
    'V1': dict(spec=110, pe=160, replay_scale=1.0, w_replay_benign=2.0),
    'V2': dict(spec=110, pe=160, replay_scale=1.5, w_replay_benign=1.0),
    'V3': dict(spec=220, pe=320, replay_scale=1.0, w_replay_benign=1.0),
    'V4': dict(spec=220, pe=320, replay_scale=1.0, w_replay_benign=2.0),
    'V5': dict(spec=220, pe=320, replay_scale=1.5, w_replay_benign=2.0),
}


def train(name, c):
    run = 'v2-' + name
    for members, rounds in (('Win32,Win64,Dot_Net', c['spec']), ('PE', c['pe'])):
        subprocess.run([PY, '-I', str(FT / 'scripts' / 'train.py'), '--run', run, '--members', members, '--rounds', str(rounds),
                        '--w-mal', str(BASE['w_mal']), '--w-clean', str(BASE['w_clean']), '--lr', str(BASE['lr']),
                        '--replay-scale', str(c['replay_scale']), '--w-replay-benign', str(c['w_replay_benign'])],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run([PY, '-I', str(FT / 'scripts' / 'slim.py'), run], check=True, stdout=subprocess.DEVNULL)
    return FT / 'models' / run


def main():
    names = sys.argv[1:] or list(CONFIGS)
    cal = load_calibration()
    thr = np.array([threshold_part(p) for p in cal['product']])
    calt = dict(X=cal['X'][thr], kind=cal['kind'][thr])
    held = {}
    for src in ('devtools', 'oem'):
        d = load_clean(src)
        h = np.array([threshold_part(p) for p in d['product']])
        held[src] = (d['X'][h], d['kind'][h])
    ev = {k: load_ember('val-2024-11-17', k) for k in KINDS}
    tr = load_bazaar('train')
    v = tr['split'] == 'val'
    data = (calt, ev, dict(X=tr['X'][v], kind=tr['kind'][v]))

    def score(folder):
        m = boosters(load_booster_texts(folder))
        r = metrics(m, data)
        for src, (X, k) in held.items():
            s = ensemble(m, X, k)
            r[f'{src}_heldout_ge_0_5'] = int((s >= 0.5).sum())
            r[f'{src}_heldout_max'] = round(float(s.max()), 4)
        return r

    path = FT / 'notes' / 'validation-v2.json'
    res = json.loads(path.read_text()) if path.exists() else {}
    for ref, folder in (('original', ORIGINAL), ('final-dt', FT / 'models' / 'final-dt')):
        if ref not in res:
            res[ref] = score(folder)
            print(ref, res[ref], flush=True)
    for name in names:
        c = CONFIGS[name]
        folder = FT / 'models' / ('v2-' + name)
        if not (folder / 'EMBER2024_PE.model').exists():
            folder = train(name, c)
        sizes = {m: len((folder / f'EMBER2024_{m}.model').read_text()) for m in MEMBERS}
        fits = sum(sizes.values()) <= TEXT_LIMIT_TOTAL - 20000 and max(sizes.values()) <= TEXT_LIMIT_MEMBER
        res[name] = dict(config=c, total_chars=sum(sizes.values()), fits=fits, **score(folder))
        print(name, res[name], flush=True)
        dump(res, path)


if __name__ == '__main__':
    main()
