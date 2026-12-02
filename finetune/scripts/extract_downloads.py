"""EMBER features for the downloaded clean installers/tools (data/clean-downloads). Reads only; executes nothing.

Top-level .exe files and PE members of vendor .zip archives (read in memory) are vectorized.
Product = download folder; threshold_part(product) holds 30% of products out for cut-off setting,
exactly like the clean CALIBRATE half. Output: features/clean/clean-downloads.npz.
"""
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

import numpy as np

REPO = Path(r'C:\Users\pc\Downloads\sqlilab\sentinelav')
sys.path.insert(0, str(REPO / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ft_common import FEAT  # noqa: E402
from extract_clean import kind_of  # noqa: E402

ROOT = Path(r'F:\SentinelAV-Work\finetune\data\clean-downloads')
MAX_MEMBER = 64 * 1024 * 1024
PER_PRODUCT = 150
OUT = 'downloads'
PREFIX = 'dl:'


def main():
    global ROOT, OUT, PREFIX
    if len(sys.argv) > 1:  # e.g. clean-devtools devtools dev:
        ROOT, OUT, PREFIX = ROOT.parent / sys.argv[1], sys.argv[2], sys.argv[3]
    report = set(np.load(FEAT / 'clean' / 'clean-report.npz')['sha256'].tolist())  # REPORT half stays unseen
    dropped_report = 0
    from sentinelav.detection.pe_classifier import extractor_class
    from sentinelav.detection.trust import signature_status
    ex = extractor_class()()
    rows, seen, skipped = [], set(), []
    for folder in sorted(p for p in ROOT.iterdir() if p.is_dir()):
        count = 0
        for f in sorted(folder.iterdir()):
            items = []
            if f.suffix.lower() in ('.zip', '.whl'):
                with zipfile.ZipFile(f) as z:
                    for info in z.infolist():
                        if count + len(items) >= PER_PRODUCT:
                            break
                        if info.is_dir() or info.file_size > MAX_MEMBER or Path(info.filename).suffix.lower() not in ('.exe', '.dll', '.sys', '.ocx', '.scr', '.pyd'):
                            continue
                        items.append((f'{f.name}!{info.filename}', z.read(info), None))
            else:
                data = f.read_bytes()
                if len(data) <= 100 * 1024 * 1024:
                    items.append((f.name, data, signature_status(f)))
                else:
                    skipped.append((f.name, 'over 100 MiB extractor cap'))
            for name, data, signed in items:
                if data[:2] != b'MZ':
                    continue
                digest = hashlib.sha256(data).hexdigest()
                if digest in seen:
                    continue
                if digest in report:
                    dropped_report += 1
                    continue
                try:
                    kind = kind_of(data)
                    v = np.asarray(ex.feature_vector(data), dtype=np.float32)
                except Exception as error:
                    skipped.append((name, type(error).__name__))
                    continue
                if v.shape != (2568,) or not np.isfinite(v).all():
                    continue
                seen.add(digest)
                count += 1
                rows.append((f'{folder.name}/{name}', folder.name, kind, digest, str(signed), v))
        print(folder.name, count, flush=True)
    np.savez(FEAT / 'clean' / f'clean-{OUT}.npz', X=np.vstack([r[5] for r in rows]), path=np.array([r[0] for r in rows]),
             product=np.array([PREFIX + r[1] for r in rows]), root=np.array([OUT] * len(rows)), kind=np.array([r[2] for r in rows]),
             sha256=np.array([r[3] for r in rows]), signed=np.array([r[4] for r in rows]))
    from collections import Counter
    print(json.dumps(dict(dropped_as_report_duplicate=dropped_report, rows=len(rows), kinds=Counter(r[2] for r in rows), signed=Counter(r[4] for r in rows), skipped=skipped[:20]), indent=1))


if __name__ == '__main__':
    main()
