"""Download clean developer-tool packages (official python.org / PyPI / git-for-windows / nodejs.org / nuget.org).

Purpose: more clean launcher/helper stubs (Python, pip/distlib/setuptools launchers, MinGit/MSYS helpers, Node),
the file class behind the clean REPORT near-misses. Approved by the user on 2026-11-13 ("Retrain with dev tools").
Each package goes to data/clean-devtools/<product>/. Nothing is executed. Files whose sha256 equals any clean
REPORT-half file are dropped later at extraction, so the REPORT test stays unseen.
"""
import hashlib
import json
import re
import time
import urllib.request
from pathlib import Path

ROOT = Path(r'F:\SentinelAV-Work\finetune\data\clean-devtools')
UA = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) research-client'}
MAX = 300 * 1024 * 1024

PYTHON = ['3.8.10', '3.9.13', '3.10.11', '3.11.9', '3.12.7', '3.13.1']
PYPI = {'setuptools': ['41.0.0', '50.3.2', '60.10.0', '65.5.0', '68.2.2', '75.1.0'],
        'pip': ['20.3.4', '22.3.1', '23.3.2', '24.2'],
        'distlib': ['0.3.1', '0.3.6', '0.3.8'],
        'virtualenv': ['20.0.35', '20.26.6']}
GIT = ['2.30.2', '2.39.2', '2.45.2']
NODE = ['v16.20.2', 'v18.20.4', 'v20.18.0']


def get(url, limit=MAX):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=300) as r:
        return r.read(limit + 1)


def save(product, url, name, log):
    try:
        data = get(url)
        if len(data) > MAX:
            raise ValueError('too large')
        folder = ROOT / product
        folder.mkdir(parents=True, exist_ok=True)
        (folder / name).write_bytes(data)
        log.append(dict(product=product, url=url, file=str(folder / name), bytes=len(data), sha256=hashlib.sha256(data).hexdigest()))
    except Exception as error:
        log.append(dict(product=product, url=url, error=type(error).__name__ + ': ' + str(error)[:120]))
    print(log[-1].get('file') or log[-1], flush=True)
    time.sleep(0.5)


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    log = []
    for v in PYTHON:
        for arch in ('amd64', 'win32'):
            save(f'python-{v}', f'https://www.python.org/ftp/python/{v}/python-{v}-embed-{arch}.zip', f'python-{v}-embed-{arch}.zip', log)
    for pkg, versions in PYPI.items():
        for v in versions:
            try:
                meta = json.loads(get(f'https://pypi.org/pypi/{pkg}/{v}/json', 4 * 1024 * 1024))
                wheel = next(u for u in meta['urls'] if u['filename'].endswith('.whl'))
                save(f'{pkg}-{v}', wheel['url'], wheel['filename'], log)
            except Exception as error:
                log.append(dict(product=pkg, url=v, error=type(error).__name__))
    for v in GIT:
        for bits in ('64', '32'):
            save(f'mingit-{v}', f'https://github.com/git-for-windows/git/releases/download/v{v}.windows.1/MinGit-{v}-{bits}-bit.zip',
                 f'MinGit-{v}-{bits}-bit.zip', log)
    for v in NODE:
        for arch in ('x64', 'x86'):
            save(f'node-{v}', f'https://nodejs.org/dist/{v}/node-{v}-win-{arch}.zip', f'node-{v}-win-{arch}.zip', log)
    save('nuget', 'https://dist.nuget.org/win-x86-commandline/latest/nuget.exe', 'nuget.exe', log)
    (ROOT / 'downloads.json').write_text(json.dumps(log, indent=1), encoding='utf-8')
    ok = [x for x in log if 'file' in x]
    print(f'{len(ok)} files, {sum(x["bytes"] for x in ok) / 2**20:.0f} MiB; {len(log) - len(ok)} failures')


if __name__ == '__main__':
    main()
