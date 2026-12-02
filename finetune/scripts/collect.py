"""Select, download and seal MalwareBazaar Windows PE samples for fine-tuning.

Mirrors sentinelav.lab.qualification.bazaar_corpus.build, but writes only under
F:\\SentinelAV-Work\\finetune\\data\\bazaar-train. Samples arrive as the provider's
password-protected ZIP and are sealed with AES-256-GCM (per-corpus key protected by
DPAPI) before touching disk. Nothing is unzipped or executed on the host.

Exclusions: every sha256 in the bazaar/dev manifest; abused remote-access tools
(signed legitimate software we deliberately do not teach the model to flag).
The bazaar-holdout corpus is never read.
"""
import argparse
import json
import os
import random
import sys
import time
from pathlib import Path

REPO = Path(r'C:\Users\pc\Downloads\sqlilab\sentinelav')
sys.path.insert(0, str(REPO / 'src'))
from sentinelav.lab.qualification.bazaar_corpus import candidates, family_of, _download, auth_key  # noqa: E402
from sentinelav.lab.qualification.zoo_inventory import MAX_ARCHIVE, blob_identity, seal  # noqa: E402
from sentinelav.response.response_files import dpapi  # noqa: E402

ROOT = Path(r'F:\SentinelAV-Work\finetune\data')
DEV_MANIFEST = Path(r'F:\SentinelAV-Work\datasets\bazaar\dev\manifest.json')
PE_TYPES = {'exe', 'dll'}
RMM = {'connectwise', 'screenconnect', 'fleetdeck', 'netsupport', 'netsupportmanager', 'anydesk', 'atera', 'meshagent',
       'meshcentral', 'simplehelp', 'remoteutilities', 'tacticalrmm', 'splashtop', 'teamviewer', 'rustdesk', 'zohoassist',
       'pdqconnect', 'level', 'itarian', 'remotepc', 'supremo', 'gotoassist', 'syncro', 'ninjarmm', 'logmein'}
# Families named as weak spots get a larger cap; everything else is capped so prolific families cannot dominate.
FOCUS = {'adware.offercore', 'wailsloader', 'valleyrat', 'overlordrat', 'salatstealer', 'rustystealer', 'vshell',
         'remusstealer', 'efimer', 'zigclipper', 'wardenstealer', 'revstealer', 'funstealer', 'acrstealer', 'phantomstealer'}


def key_for(root):
    path = root / 'key.dpapi'
    if path.is_file():
        return dpapi(path.read_bytes(), decrypt=True)
    key = os.urandom(32)
    path.write_bytes(dpapi(key))
    return key


def choose(rows, count, seed, cap, focus_cap, unlabeled_cap):
    rng = random.Random(seed)
    fams = {}
    for row in rows:
        fams.setdefault(family_of(row), []).append(row)
    pool = []
    for name in sorted(fams):
        members = sorted(fams[name], key=lambda r: r['sha256_hash'])
        rng.shuffle(members)
        limit = unlabeled_cap if name.startswith('unlabeled-') else focus_cap if name in FOCUS else cap
        pool += members[:limit]
    rng.shuffle(pool)
    return pool[:count]


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--name', default='bazaar-train')
    p.add_argument('--export', default=r'F:\SentinelAV-Work\downloads\abusech\full.csv.zip')
    p.add_argument('--start', default='2026-05-01 00:00:00')
    p.add_argument('--end', default='2026-11-17 00:00:00')
    p.add_argument('--count', type=int, default=3500)
    p.add_argument('--seed', type=int, default=20261112)
    p.add_argument('--cap', type=int, default=30)
    p.add_argument('--focus-cap', type=int, default=80)
    p.add_argument('--unlabeled-cap', type=int, default=700)
    p.add_argument('--delay', type=float, default=1.0)
    p.add_argument('--workers', type=int, default=4)
    p.add_argument('--dry-run', action='store_true')
    p.add_argument('--priority', default='', help='comma list of weak families to top up first')
    p.add_argument('--priority-cap', type=int, default=150)
    a = p.parse_args()
    if a.end > '2026-11-17 00:00:00':
        raise SystemExit('Training samples must be first seen before 2026-11-17 00:00 UTC')
    dev = {e['sha256'] for e in json.loads(DEV_MANIFEST.read_text(encoding='utf-8'))['entries']}
    dev |= {e['sha256'] for e in json.loads(DEV_MANIFEST.read_text(encoding='utf-8'))['skipped']}
    rows = [r for r in candidates(a.export, a.start, a.end)
            if r.get('file_type_guess') in PE_TYPES and r['sha256_hash'] not in dev and family_of(r) not in RMM]
    chosen = choose(rows, a.count, a.seed, a.cap, a.focus_cap, a.unlabeled_cap)
    print(f'{len(rows)} eligible rows; {len(chosen)} chosen', flush=True)
    if a.dry_run:
        from collections import Counter
        print(Counter(family_of(r) for r in chosen).most_common(60))
        print(Counter(r['first_seen_utc'][:7] for r in chosen))
        return
    root = ROOT / a.name
    root.mkdir(parents=True, exist_ok=True)
    mpath = root / 'manifest.json'
    manifest = json.loads(mpath.read_text(encoding='utf-8')) if mpath.is_file() else dict(
        schema=1, name=a.name, export=a.export, window=[a.start, a.end], seed=a.seed, created_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        exclusions=dict(dev_manifest=str(DEV_MANIFEST), dev_count=len(dev), rmm_families=sorted(RMM)), entries=[], skipped=[])
    transient = ('HTTP 5', 'RemoteDisconnected', 'URLError', 'TimeoutError', 'ConnectionResetError', 'IncompleteRead')
    manifest['skipped'] = [s for s in manifest['skipped'] if not s['reason'].startswith(transient)]
    done = {e['sha256'] for e in manifest['entries']} | {e['sha256'] for e in manifest['skipped']}
    key, secret = key_for(root), auth_key()
    todo = [row for row in chosen if row['sha256_hash'] not in done]
    if a.priority:
        # Extra samples of the weakest families, downloaded first (same window, same exclusions).
        rng, picked = random.Random(a.seed + 1), {r['sha256_hash'] for r in chosen}
        extra = []
        for fam in a.priority.split(','):
            members = sorted((r for r in rows if family_of(r) == fam and r['sha256_hash'] not in picked), key=lambda r: r['sha256_hash'])
            rng.shuffle(members)
            have = sum(1 for e in manifest['entries'] if e['family'] == fam)
            extra += [r for r in members if r['sha256_hash'] not in done][:max(0, a.priority_cap - have)]
        print(f'priority extra: {len(extra)}', flush=True)
        todo = extra + todo
    if any(row['sha256_hash'] in dev for row in todo):
        raise SystemExit('dev sample reached the download loop')
    from concurrent.futures import ThreadPoolExecutor

    def fetch(row):
        for attempt in range(5):
            time.sleep(a.delay + attempt * 20)
            data, problem = _download(row['sha256_hash'], secret)
            if data is not None or not str(problem).startswith(transient):
                return row, data, problem
        return row, None, 'transient:' + str(problem)

    pool = ThreadPoolExecutor(a.workers)
    for i, (row, data, problem) in enumerate(pool.map(fetch, todo), 1):
        sha = row['sha256_hash']
        if data is None and str(problem).startswith('transient:'):
            continue  # retried next run, not recorded as skipped
        if data is None or len(data) > MAX_ARCHIVE:
            manifest['skipped'].append(dict(sha256=sha, reason=(problem or 'Archive over 64 MiB')[:120]))
            if problem and ('limit' in problem.lower() or 'HTTP 429' in problem):
                print('Rate limited; stopping for now', flush=True)
                pool.shutdown(wait=False, cancel_futures=True)
                break
        else:
            blob = blob_identity(data)
            (root / (blob + '.sealed')).write_bytes(seal(data, key, blob))
            manifest['entries'].append(dict(sha256=sha, blob=blob, bytes=len(data), family=family_of(row),
                                            file_type=row.get('file_type_guess', ''), first_seen=row['first_seen_utc'],
                                            signature=row.get('signature', '')))
        if i % 25 == 0 or i == len(todo):
            mpath.write_text(json.dumps(manifest, indent=1), encoding='utf-8')
            print(f'{i}/{len(todo)}; {len(manifest["entries"])} sealed, {len(manifest["skipped"])} skipped', flush=True)
    mpath.write_text(json.dumps(manifest, indent=1), encoding='utf-8')
    print(f'{len(manifest["entries"])} sealed, {len(manifest["skipped"])} skipped', flush=True)


if __name__ == '__main__':
    main()
