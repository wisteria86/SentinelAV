"""Clean hard negatives from the Windows Package Manager community index (approved by the user 2026-11-13).

- Index: cdn.winget.microsoft.com/cache/source.msix (Public/index.db), saved in data/winget/.
- Seeded sample of --packages package ids; latest version of each; one installer per package
  (x64 > x86 > neutral), types exe/inno/nullsoft/burn/zip/portable only (msi/msix/appx are not PE), <= --max-mb.
- Every download must match the manifest's InstallerSha256, else it is discarded.
- Each file is vectorized in memory with the repository extractor (top-level PE, or PE members of a zip,
  at most 40 per package) and deleted; nothing is executed. Files byte-identical to a clean REPORT-half
  file are dropped. Product = 'wg:' + package id (threshold_part holds 30% of packages out).
Output: features/clean/clean-winget.npz and data/winget/winget-log.json (url, sha256, outcome per package).
"""
import argparse
import hashlib
import io
import json
import random
import sqlite3
import ssl
import sys
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import numpy as np

REPO = Path(r'C:\Users\pc\Downloads\sqlilab\sentinelav')
sys.path.insert(0, str(REPO / 'src'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from ft_common import FEAT, FT  # noqa: E402
from extract_clean import kind_of  # noqa: E402

ROOT = FT / 'data' / 'winget'
CDN = 'https://cdn.winget.microsoft.com/cache/'
TYPES = {'exe', 'inno', 'nullsoft', 'burn', 'zip', 'portable'}
UA = {'User-Agent': 'research-client'}
PER_PACKAGE = 40
MAX_MEMBER = 64 * 1024 * 1024


def ctx():
    import truststore
    return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)


def get(url, limit, c):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=180, context=c) as r:
        length = r.headers.get('Content-Length')
        if length and int(length) > limit:
            raise ValueError('too large')
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError('too large')
    return data


def latest(db):
    def vkey(v):
        return [int(p) if p.isdigit() else -1 for p in v.replace('-', '.').split('.')]
    rows = db.execute('select i.id, v.version, m.pathpart from manifest m join ids i on i.rowid=m.id join versions v on v.rowid=m.version').fetchall()
    best = {}
    for pid, ver, pp in rows:
        if pid not in best or vkey(ver) > vkey(best[pid][0]):
            best[pid] = (ver, pp)
    return best


def path_of(db, pp):
    parts = []
    while pp:
        parent, part = db.execute('select parent, pathpart from pathparts where rowid=?', (pp,)).fetchone()
        parts.append(part)
        pp = parent
    return '/'.join(reversed(parts))


def pick_installer(manifest):
    import yaml
    m = yaml.safe_load(manifest)
    default_type = str(m.get('InstallerType', '')).lower()
    best = None
    for inst in m.get('Installers') or []:
        t = str(inst.get('InstallerType', default_type)).lower()
        if t not in TYPES or not inst.get('InstallerUrl') or not inst.get('InstallerSha256'):
            continue
        rank = {'x64': 0, 'x86': 1, 'neutral': 2}.get(str(inst.get('Architecture', '')).lower(), 9)
        if best is None or rank < best[0]:
            best = (rank, inst['InstallerUrl'], inst['InstallerSha256'].lower(), t)
    return best


def items_of(data, t):
    if data[:2] == b'PK':
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            n = 0
            for info in z.infolist():
                if n >= PER_PACKAGE:
                    break
                if info.is_dir() or info.file_size > MAX_MEMBER or Path(info.filename).suffix.lower() not in ('.exe', '.dll', '.sys', '.ocx', '.scr', '.pyd'):
                    continue
                d = z.read(info)
                if d[:2] == b'MZ':
                    n += 1
                    yield info.filename, d
    elif data[:2] == b'MZ':
        yield '', data


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--packages', type=int, default=1200)
    ap.add_argument('--max-mb', type=int, default=30)
    ap.add_argument('--seed', type=int, default=20261113)
    ap.add_argument('--workers', type=int, default=4)
    a = ap.parse_args()
    from sentinelav.detection.pe_classifier import extractor_class
    ex = extractor_class()()
    db = sqlite3.connect(ROOT / 'index.db', check_same_thread=False)
    best = latest(db)
    ids = sorted(best)
    random.Random(a.seed).shuffle(ids)
    report = set(np.load(FEAT / 'clean' / 'clean-report.npz')['sha256'].tolist())
    c = ctx()
    log, rows, seen = [], [], set()

    def fetch(pid):
        ver, pp = best[pid]
        try:
            inst = pick_installer(get(CDN + path_of(db, pp), 2 * 1024 * 1024, c))
            if not inst:
                return pid, ver, None, 'no PE installer type'
            _, url, sha, t = inst
            data = get(url, a.max_mb * 1024 * 1024, c)
            if hashlib.sha256(data).hexdigest() != sha:
                return pid, ver, None, 'sha256 mismatch'
            return pid, ver, (url, sha, t, data), 'ok'
        except Exception as error:
            return pid, ver, None, type(error).__name__ + ': ' + str(error)[:80]

    ok = 0
    with ThreadPoolExecutor(a.workers) as pool:
        futures = [pool.submit(fetch, pid) for pid in ids[:int(a.packages * 3.5)]]  # many packages have no PE installer
        for fut in as_completed(futures):
            pid, ver, got, outcome = fut.result()
            entry = dict(id=pid, version=ver, outcome=outcome)
            if got and ok < a.packages:
                url, sha, t, data = got
                entry.update(url=url, sha256=sha, type=t, bytes=len(data), vectors=0)
                try:
                    for member, d in items_of(data, t):
                        digest = hashlib.sha256(d).hexdigest()
                        if digest in seen or digest in report:
                            continue
                        v = np.asarray(ex.feature_vector(d), dtype=np.float32)
                        if v.shape != (2568,) or not np.isfinite(v).all():
                            continue
                        seen.add(digest)
                        rows.append((f'{pid}/{Path(url).name}' + (f'!{member}' if member else ''), 'wg:' + pid, kind_of(d), digest, v))
                        entry['vectors'] += 1
                except Exception as error:
                    entry['outcome'] = 'extract ' + type(error).__name__
                ok += entry['vectors'] > 0
                del data
            log.append(entry)
            if len(log) % 50 == 0:
                print(time.strftime('%H:%M:%S'), len(log), 'packages tried,', ok, 'with vectors,', len(rows), 'rows', flush=True)
            if ok >= a.packages:
                for f in futures:
                    f.cancel()
                break
    (ROOT / 'winget-log.json').write_text(json.dumps(log, indent=1), encoding='utf-8')
    np.savez(FEAT / 'clean' / 'clean-winget.npz', X=np.vstack([r[4] for r in rows]), path=np.array([r[0] for r in rows]),
             product=np.array([r[1] for r in rows]), root=np.array(['winget'] * len(rows)), kind=np.array([r[2] for r in rows]),
             sha256=np.array([r[3] for r in rows]), signed=np.array(['None'] * len(rows)))
    from collections import Counter
    print(json.dumps(dict(packages_with_vectors=ok, rows=len(rows), kinds=Counter(r[2] for r in rows),
                          outcomes=Counter(e['outcome'].split(':')[0] for e in log).most_common(8)), indent=1))


if __name__ == '__main__':
    main()
