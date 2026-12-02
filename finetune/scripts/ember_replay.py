"""Stream EMBER2024 weekly jsonl members over HTTP range reads and keep vectorized features.

Replay (training) weeks are spread over the training year; the evaluation week is the
newest test week, 2024-12-08..2024-12-14. Only feature vectors, labels and a few
metadata fields are kept (float32 .npz under features/ember/).
"""
import argparse
import io
import json
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import numpy as np

REPO = Path(r'C:\Users\pc\Downloads\sqlilab\sentinelav')
sys.path.insert(0, str(REPO / 'src'))
OUT = Path(r'F:\SentinelAV-Work\finetune\features\ember')
LOCAL = Path(r'F:\SentinelAV-Work\datasets\ember2024')
BASE = 'https://huggingface.co/datasets/joyce8/EMBER2024/resolve/main/'


class HttpFile(io.RawIOBase):
    def __init__(self, url):
        self.url, self.pos = url, 0
        with urllib.request.urlopen(urllib.request.Request(url, method='HEAD'), timeout=60) as r:
            self.size = int(r.headers['Content-Length'])
            self.url = r.url

    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.pos

    def seek(self, off, whence=0):
        self.pos = off if whence == 0 else self.pos + off if whence == 1 else self.size + off
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        if n == 0 or self.pos >= self.size:
            return b''
        end = min(self.pos + n, self.size) - 1
        for attempt in range(8):
            try:
                req = urllib.request.Request(self.url, headers={'Range': f'bytes={self.pos}-{end}'})
                with urllib.request.urlopen(req, timeout=300) as r:
                    data = r.read()
                if len(data) == end - self.pos + 1:
                    break
            except (urllib.error.URLError, OSError, TimeoutError):
                pass
            time.sleep(5 * (attempt + 1))
        else:
            raise IOError('range read failed')
        self.pos += len(data)
        return data

    def readinto(self, b):
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)


def open_archive(name):
    local = LOCAL / name
    if local.is_file():
        return zipfile.ZipFile(local)
    return zipfile.ZipFile(io.BufferedReader(HttpFile(BASE + name), buffer_size=8 << 20))


def harvest(kind, split, picks, stride, extractor, tag):
    archive = open_archive(f'{kind}_{split}.zip')
    members = sorted(archive.infolist(), key=lambda i: i.filename)
    X, y, fam, week, signed = [], [], [], [], []
    for index in picks:
        member = members[index]
        t0 = time.time()
        n = 0
        with archive.open(member) as stream:
            for line_no, line in enumerate(stream):
                if line_no % stride:
                    continue
                rec = json.loads(line)
                if rec.get('label') not in (0, 1):
                    continue
                v = np.asarray(extractor.process_raw_features(rec), dtype=np.float32)
                if v.shape != (2568,) or not np.isfinite(v).all():
                    continue
                X.append(v); y.append(rec['label']); fam.append(str(rec.get('family') or ''))
                week.append(member.filename[:21]); signed.append(bool((rec.get('authenticode') or {}).get('num_certs')))
                n += 1
        print(f'{tag} {kind} {member.filename}: {n} rows in {time.time()-t0:.0f}s', flush=True)
    np.savez(OUT / f'{tag}-{kind}.npz', X=np.vstack(X), y=np.array(y, dtype=np.int8), family=np.array(fam),
             week=np.array(week), signed=np.array(signed))


def main():
    from sentinelav.detection.pe_classifier import extractor_class
    ap = argparse.ArgumentParser()
    ap.add_argument('--what', choices=('replay', 'test', 'val'), required=True)
    ap.add_argument('--kinds', default='Dot_Net,Win64,Win32')
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    extractor = extractor_class()()
    for kind in a.kinds.split(','):
        if a.what == 'val':
            # A training week not used for replay (2024-09-08..14): model selection only, never a reported test.
            # Test week 2024-11-17..23: outside the published models' training data, and not the reported (newest) test week.
            harvest(kind, 'test', [-4], dict(Win32=2, Win64=1, Dot_Net=1)[kind], extractor, 'val-2024-11-17')
        elif a.what == 'test':
            harvest(kind, 'test', [-1], 1, extractor, 'test-2024-12-08')
        else:
            # Six training weeks across the year, newest-weighted; stride sets roughly 60k/40k/25k rows.
            stride = dict(Win32=5, Win64=3, Dot_Net=1)[kind]
            harvest(kind, 'train', [-1, -3, -8, -17, -30, -45], stride, extractor, 'replay')


if __name__ == '__main__':
    main()
