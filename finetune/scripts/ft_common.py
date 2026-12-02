"""Shared helpers: data loading, splits, and ensemble scoring identical to detection/pe_ensemble.py."""
import hashlib
import json
from pathlib import Path

import numpy as np

FT = Path(r'F:\SentinelAV-Work\finetune')
FEAT = FT / 'features'
ORIGINAL = Path(r'F:\SentinelAV-Work\models\ember2024-published')
KINDS = ('Win32', 'Win64', 'Dot_Net')
MEMBERS = ('PE', 'Win32', 'Win64', 'Dot_Net')
TEXT_LIMIT_MEMBER = 5 * 1024 * 1024
TEXT_LIMIT_TOTAL = 16 * 1024 * 1024


def threshold_part(product):
    """Calibrate-half products are split again: 30% are never trained on and only set cut-offs."""
    return int(hashlib.sha256(('ft-threshold:' + product).encode()).hexdigest()[:8], 16) % 10 < 3


def load_booster_texts(folder, prefix='EMBER2024_'):
    return {m: (Path(folder) / f'{prefix}{m}.model').read_text() for m in MEMBERS}


def boosters(texts):
    import lightgbm as lgb
    return {m: lgb.Booster(model_str=t) for m, t in texts.items()}


def combine(*scores):
    s = np.clip(np.vstack(scores), 1e-12, 1 - 1e-12)
    z = np.clip(np.log(s / (1 - s)).mean(axis=0), -700, 700)
    return 1 / (1 + np.exp(-z))


def ensemble(models, X, kinds, member_scores=False):
    """Same routing and pooling as pe_ensemble.predict_vector: mean logit of the type specialist and PE."""
    out = np.zeros(len(X))
    pe = models['PE'].predict(X, num_threads=8) if len(X) else np.zeros(0)
    spec = np.zeros(len(X))
    for k in KINDS:
        idx = np.where(kinds == k)[0]
        if len(idx):
            spec[idx] = models[k].predict(X[idx], num_threads=8)
    out = combine(pe, spec) if len(X) else out
    return (out, pe, spec) if member_scores else out


def load_npz(path):
    d = np.load(path, allow_pickle=False)
    return {k: d[k] for k in d.files}


def load_clean(split):
    return load_npz(FEAT / 'clean' / f'clean-{split}.npz')


def load_bazaar(name):
    return load_npz(FEAT / 'bazaar' / f'{name}.npz')


def load_bazaar_train(include_daily=True):
    """Training malware: per-sample set (train.npz) plus daily-archive set (daily.npz, if converted)."""
    parts = [load_bazaar('train')]
    if include_daily and (FEAT / 'bazaar' / 'daily.npz').exists():
        parts.append(load_bazaar('daily'))
    keys = ('X', 'kind', 'split', 'sha256', 'member_sha256', 'family')
    return {k: np.concatenate([p[k] for p in parts]) for k in keys}


def load_ember(tag, kind):
    return load_npz(FEAT / 'ember' / f'{tag}-{kind}.npz')


def rates(scores, cuts=(0.5, 0.7, 0.9, 0.95, 0.98, 0.99)):
    return {c: float((scores >= c).mean()) if len(scores) else float('nan') for c in cuts}


def sha256_text(t):
    return hashlib.sha256(t.encode()).hexdigest()


def dump(obj, path):
    Path(path).write_text(json.dumps(obj, indent=1, default=float), encoding='utf-8')


def load_calibration():
    """Clean calibration pool: this PC's CALIBRATE half plus downloaded clean installers (if extracted)."""
    parts = [load_clean('calibrate')]
    for extra in ('downloads', 'devtools', 'oem', 'winget'):
        if (FEAT / 'clean' / f'clean-{extra}.npz').exists():
            parts.append(load_clean(extra))
    keys = ('X', 'kind', 'product', 'sha256', 'path')
    return {k: np.concatenate([p[k] for p in parts]) for k in keys}
