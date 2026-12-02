"""Continue training the four published EMBER2024 LightGBM members (init_model; original 500 trees kept).

Training data per member (PE = all kinds; specialists = their own kind):
  - EMBER2024 replay rows (benign + malicious, 2023-24), weight 1
  - MalwareBazaar train rows (malicious, 2026-05..2026-11-16, dev excluded), weight --w-mal
  - clean CALIBRATE-half rows of this PC, fit part only (threshold part held out), weight --w-clean
Writes models/<run>/EMBER2024_<member>.model (same text format as the published files).
"""
import argparse
import json
import time

import numpy as np

import sys as _sys, os as _os
_sys.path.insert(0, _os.path.dirname(_os.path.abspath(__file__)))
from ft_common import (FT, KINDS, MEMBERS, ORIGINAL, TEXT_LIMIT_MEMBER, TEXT_LIMIT_TOTAL, dump, load_bazaar, load_bazaar_train,
                       load_booster_texts, load_clean, load_ember, threshold_part)

REPLAY_CAP = dict(Win32=45000, Win64=30000, Dot_Net=25000)


def gather(kinds, a, rng):
    Xs, ys, ws, src = [], [], [], []
    for k in kinds:
        r = load_ember('replay', k)
        cap = int(REPLAY_CAP[k] * a.replay_scale)
        idx = rng.permutation(len(r['y']))[:cap if len(kinds) == 1 else int(cap * a.pe_replay_frac)]
        yk = r['y'][idx].astype(np.float32)
        Xs.append(r['X'][idx]); ys.append(yk); ws.append(np.where(yk == 0, a.w_replay_benign, 1.0).astype(np.float32)); src += ['replay'] * len(idx)
        del r
    b = load_bazaar_train(not a.no_daily) if not a.no_bazaar else dict(X=np.zeros((0, 2568), np.float32), kind=np.array([], str), split=np.array([], str))
    m = np.isin(b['kind'], kinds) & (b['split'] == 'fit')
    Xs.append(b['X'][m]); ys.append(np.ones(m.sum(), np.float32)); ws.append(np.full(m.sum(), a.w_mal, np.float32)); src += ['bazaar'] * int(m.sum())
    for split, tag in (('calibrate', 'clean'), ('downloads', 'downloads'), ('devtools', 'devtools'), ('oem', 'oem'), ('winget', 'winget')):
        if split != 'calibrate' and (a.no_downloads or not (FT / 'features' / 'clean' / f'clean-{split}.npz').exists()):
            continue
        if (split == 'devtools' and a.no_devtools) or (split == 'oem' and a.no_oem) or (split == 'winget' and a.no_winget):
            continue
        c = load_clean(split)
        fit = np.array([not threshold_part(p) for p in c['product']])
        m = np.isin(c['kind'], kinds) & fit
        Xs.append(c['X'][m]); ys.append(np.zeros(m.sum(), np.float32)); ws.append(np.full(m.sum(), a.w_clean, np.float32)); src += [tag] * int(m.sum())
    return np.vstack(Xs), np.concatenate(ys), np.concatenate(ws), np.array(src)


def main():
    import lightgbm as lgb
    ap = argparse.ArgumentParser()
    ap.add_argument('--run', required=True)
    ap.add_argument('--rounds', type=int, default=110)
    ap.add_argument('--lr', type=float, default=0.05)
    ap.add_argument('--leaves', type=int, default=31)
    ap.add_argument('--w-mal', type=float, default=6.0)
    ap.add_argument('--w-clean', type=float, default=6.0)
    ap.add_argument('--pe-replay-frac', type=float, default=0.6)
    ap.add_argument('--members', default=','.join(MEMBERS))
    ap.add_argument('--seed', type=int, default=20261112)
    ap.add_argument('--no-bazaar', action='store_true', help='pipeline test only')
    ap.add_argument('--no-downloads', action='store_true')
    ap.add_argument('--no-devtools', action='store_true')
    ap.add_argument('--no-oem', action='store_true')
    ap.add_argument('--no-winget', action='store_true')
    ap.add_argument('--no-daily', action='store_true')
    ap.add_argument('--replay-scale', type=float, default=1.0, help='multiplies REPLAY_CAP (limited by rows available)')
    ap.add_argument('--w-replay-benign', type=float, default=1.0, help='weight of EMBER replay benign rows')
    a = ap.parse_args()
    out = FT / 'models' / a.run
    out.mkdir(parents=True, exist_ok=True)
    base = load_booster_texts(ORIGINAL)
    params = dict(objective='binary', learning_rate=a.lr, num_leaves=a.leaves, min_data_in_leaf=50, min_sum_hessian_in_leaf=1.0,
                  feature_fraction=0.5, bagging_fraction=0.8, bagging_freq=1, lambda_l2=1.0, max_bin=255,
                  seed=a.seed, deterministic=True, force_col_wise=True, num_threads=8, verbose=-1)
    prev = json.loads((out / 'train-log.json').read_text()) if (out / 'train-log.json').exists() else {}
    log = dict(args=vars(a), params=params, members=prev.get('members', {}), invocations=prev.get('invocations', []) + [vars(a)])
    for member in a.members.split(','):
        t0 = time.time()
        rng = np.random.default_rng(a.seed)
        kinds = list(KINDS) if member == 'PE' else [member]
        X, y, w, src = gather(kinds, a, rng)
        init = lgb.Booster(model_str=base[member])
        ds = lgb.Dataset(X, y, weight=w, free_raw_data=True, params=dict(max_bin=255))
        booster = lgb.train(params, ds, num_boost_round=a.rounds, init_model=init, keep_training_booster=False)
        text = booster.model_to_string()
        # The original trees must be untouched: the first 500 iterations predict exactly as before.
        probe = X[rng.choice(len(X), 2000, replace=False)]
        if not np.array_equal(booster.predict(probe, num_iteration=500, raw_score=True), init.predict(probe, raw_score=True)):
            raise SystemExit(member + ': original trees changed')
        (out / f'EMBER2024_{member}.model').write_text(text, newline='\n')
        log['members'][member] = dict(rows=len(y), counts={s: int((src == s).sum()) for s in ('replay', 'bazaar', 'clean', 'downloads', 'devtools', 'oem', 'winget')},
                                      positives=int(y.sum()), trees=booster.num_trees(), chars=len(text), seconds=round(time.time() - t0))
        print(member, log['members'][member], flush=True)
        del X, y, w, ds, booster
    total = sum(len((out / f'EMBER2024_{m}.model').read_text()) if (out / f'EMBER2024_{m}.model').exists() else len(base[m]) for m in MEMBERS)
    log['total_chars'] = total
    log['fits_loader_budget'] = total <= TEXT_LIMIT_TOTAL and all(
        len((out / f'EMBER2024_{m}.model').read_text()) <= TEXT_LIMIT_MEMBER for m in MEMBERS if (out / f'EMBER2024_{m}.model').exists())
    dump(log, out / 'train-log.json')
    print(json.dumps(dict(total_chars=total, fits=log['fits_loader_budget'])))


if __name__ == '__main__':
    main()
