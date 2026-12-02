"""Extract EMBER v3 feature vectors from this PC's installed (presumed clean) PE programs.

Uses the same roots, product grouping and calibrate/report split as
tools/evaluation/evaluate_false_positives.py (whole products go to one half).
Reads files only; nothing is executed. Output: one .npz per half under features/clean/.
"""
import argparse
import hashlib
import os
import random
import sys
import time
from collections import defaultdict
from multiprocessing import Pool
from pathlib import Path

REPO = Path(r'C:\Users\pc\Downloads\sqlilab\sentinelav')
sys.path.insert(0, str(REPO / 'src'))
sys.path.insert(0, str(REPO))
OUT = Path(r'F:\SentinelAV-Work\finetune\features\clean')
PE_SUFFIXES = {'.exe', '.dll', '.sys', '.scr', '.ocx', '.pyd'}
MAX_BYTES = 64 * 1024 * 1024

_extractor = None


def kind_of(data):
    import pefile
    image = pefile.PE(data=data, fast_load=True)
    try:
        d = image.OPTIONAL_HEADER.DATA_DIRECTORY
        return 'Dot_Net' if len(d) > 14 and d[14].VirtualAddress else 'Win64' if image.OPTIONAL_HEADER.Magic == 0x20b else 'Win32'
    finally:
        image.close()


def work(item):
    global _extractor
    import numpy as np
    root, product, path = item
    try:
        p = Path(path)
        if p.stat().st_size > MAX_BYTES or p.stat().st_size < 64:
            return None
        data = p.read_bytes()
        if data[:2] != b'MZ':
            return None
        kind = kind_of(data)
        if _extractor is None:
            from sentinelav.detection.pe_classifier import extractor_class
            _extractor = extractor_class()()
        vec = np.asarray(_extractor.feature_vector(data), dtype=np.float32)
        if vec.shape != (2568,) or not np.isfinite(vec).all():
            return None
        return (path, product, root, kind, hashlib.sha256(data).hexdigest(), vec)
    except Exception:
        return None


def enumerate_half(split, per_product):
    from tools.evaluation.evaluate_false_positives import default_roots, refuse_private, product_of, half_of
    products = defaultdict(list)
    for root in default_roots():
        refuse_private(root)
        for folder, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if not (Path(folder) / d).is_junction() and not (Path(folder) / d).is_symlink()]
            for name in files:
                if Path(name).suffix.casefold() not in PE_SUFFIXES:
                    continue
                path = Path(folder) / name
                product = product_of(root, path)
                if half_of(product) == split:
                    products[(str(root), product)].append(str(path))
    rng = random.Random(20261112)
    chosen = []
    for (root, product), paths in sorted(products.items()):
        paths = sorted(paths)
        rng.shuffle(paths)
        chosen += [(root, product, p) for p in paths[:per_product]]
    return chosen, len(products)


def main():
    import numpy as np
    ap = argparse.ArgumentParser()
    ap.add_argument('--split', choices=('calibrate', 'report'), required=True)
    ap.add_argument('--per-product', type=int, default=400)
    ap.add_argument('--workers', type=int, default=6)
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    chosen, nproducts = enumerate_half(a.split, a.per_product)
    print(f'{a.split}: {nproducts} products, {len(chosen)} PE candidates', flush=True)
    rows, seen, t0 = [], set(), time.time()
    with Pool(a.workers) as pool:
        for i, r in enumerate(pool.imap_unordered(work, chosen, chunksize=8), 1):
            if r and r[4] not in seen:
                seen.add(r[4])
                rows.append(r)
            if i % 2000 == 0:
                print(f'{i}/{len(chosen)} done, {len(rows)} unique vectors, {time.time()-t0:.0f}s', flush=True)
    X = np.vstack([r[5] for r in rows]).astype(np.float32)
    meta = np.array([(r[0], r[1], r[2], r[3], r[4]) for r in rows], dtype=object)
    np.savez(OUT / f'clean-{a.split}.npz', X=X, path=meta[:, 0].astype(str), product=meta[:, 1].astype(str),
             root=meta[:, 2].astype(str), kind=meta[:, 3].astype(str), sha256=meta[:, 4].astype(str))
    print(f'saved {len(rows)} vectors in {time.time()-t0:.0f}s', flush=True)


if __name__ == '__main__':
    main()
