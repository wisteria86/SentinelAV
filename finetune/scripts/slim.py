"""Shrink a fine-tuned member's text without changing any prediction or any original tree.

- Trees 0..499 (the published trees) are kept byte-identical.
- Trees 500+ (ours) drop the per-node training statistics that prediction never reads:
  split_gain, internal_value, internal_weight, internal_count, leaf_weight, leaf_count.
- The trailing feature_importances / parameters sections are dropped ('pandas_categorical:null' is kept).
- The header's tree_sizes line is recomputed so LightGBM's parallel parser finds every tree.
check() proves: original tree text identical, predictions (raw scores) bit-identical on given rows.
Usage: python -I slim.py <run>   (rewrites models/<run>/EMBER2024_*.model in place, keeps *.full copies)
"""
import re
import sys
from pathlib import Path

STATS = ('split_gain=', 'internal_value=', 'internal_weight=', 'internal_count=', 'leaf_weight=', 'leaf_count=')
ORIGINAL_TREES = 500


def split(text):
    end = text.index('\nend of trees\n')
    starts = [m.start() + 1 for m in re.finditer(r'\nTree=\d+\n', text[:end + 1])]
    header = text[:starts[0]]
    trees = [text[a:b] for a, b in zip(starts, starts[1:] + [end + 1])]
    return header, trees, text[end + 1:]


def slim(text):
    header, trees, _ = split(text)
    sizes_line = next(l for l in header.split('\n') if l.startswith('tree_sizes='))
    if [int(x) for x in sizes_line[len('tree_sizes='):].split()] != [len(t.encode()) for t in trees]:
        raise ValueError('tree_sizes layout not understood')
    out = trees[:ORIGINAL_TREES]
    for t in trees[ORIGINAL_TREES:]:
        lines = t.split('\n')
        out.append('\n'.join(l for l in lines if not l.startswith(STATS)))
    header = header.replace(sizes_line, 'tree_sizes=' + ' '.join(str(len(t.encode())) for t in out))
    return header + ''.join(out) + 'end of trees\n\npandas_categorical:null\n'


def check(full, small, X):
    import lightgbm as lgb
    import numpy as np
    if split(full)[1][:ORIGINAL_TREES] != split(small)[1][:ORIGINAL_TREES]:
        raise ValueError('original tree text changed')
    a, b = lgb.Booster(model_str=full), lgb.Booster(model_str=small)
    if a.num_trees() != b.num_trees():
        raise ValueError('tree count changed')
    if not np.array_equal(a.predict(X, raw_score=True), b.predict(X, raw_score=True)):
        raise ValueError('predictions changed')


def main():
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import numpy as np
    from ft_common import FT, KINDS, MEMBERS, load_bazaar, load_clean, load_ember
    run = FT / 'models' / sys.argv[1]
    parts = [load_bazaar('dev')['X'], load_clean('report')['X'][:2000]] + [load_ember('val-2024-11-17', k)['X'][:1000] for k in KINDS]
    X = np.vstack(parts)
    for m in MEMBERS:
        path = run / f'EMBER2024_{m}.model'
        full = path.read_text()
        if 'feature_importances:' not in full:
            print(m, 'already slim'); continue
        small = slim(full)
        check(full, small, X)
        (run / f'EMBER2024_{m}.model.full').write_text(full, newline='\n')
        path.write_text(small, newline='\n')
        print(m, len(full), '->', len(small), f'(checked on {len(X)} rows)', flush=True)


if __name__ == '__main__':
    main()
