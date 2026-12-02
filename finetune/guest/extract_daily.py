"""GUEST ONLY. Runs inside the offline Windows Sandbox; refuses to run anywhere else.

Reads chunk-sealed MalwareBazaar daily archives straight from the read-only mapped folder
C:\\FT-Daily through a seekable reader that decrypts (AES-256-GCM) only the 16 MB records it
needs, so neither the archive nor any sample is ever written to disk. Only members named in
the host's want-list are opened; each is checked (MZ, sha256 equals its name) and vectorized
with the pinned EMBER v3 extractor in a worker pool. Output: numeric rows only, in C:\\FT-Output.
"""
import base64
import hashlib
import io
import json
import multiprocessing as mp
import os
import struct
import sys
import time
from pathlib import Path

RUNTIME = Path(r'C:\FT-Runtime')
INPUT = Path(r'C:\FT-Input')
DAILY = Path(r'C:\FT-Daily')
OUTPUT = Path(r'C:\FT-Output')
KEYFILE = Path(r'C:\FT-Local\daily-keys.json')
MAGIC = b'FTDAY1'
CONTEXT = b'SentinelAV-ft-daily-v1:'
PASSWORDS = (b'infected', b'malware', b'virus')
MAX_MEMBER = 64 * 1024 ** 2
SAMPLE_TIMEOUT = 180
WORKERS = 5

sys.path[:0] = [str(RUNTIME), str(RUNTIME / 'site')]
from extract_guest import vectorize  # noqa: E402  (same pinned extractor and kind rule as the per-sample job)


class SealedReader(io.RawIOBase):
    """Seekable read-only view of a chunk-sealed archive; decrypts records on demand, caches two."""

    def __init__(self, path, key, day):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.f = open(path, 'rb')
        if self.f.read(6) != MAGIC:
            raise ValueError('not a sealed daily archive')
        (n,) = struct.unpack('>Q', self.f.read(8))
        h = json.loads(self.f.read(n))
        if h['day'] != day:
            raise ValueError('day mismatch')
        self.base, self.size, self.chunk, self.chunks = 14 + n, h['size'], h['chunk'], h['chunks']
        self.aes, self.day, self.pos, self.cache = AESGCM(key), day, 0, {}

    def _record(self, i):
        if i in self.cache:
            return self.cache[i]
        plain = min(self.chunk, self.size - i * self.chunk)
        self.f.seek(self.base + i * (self.chunk + 28))
        rec = self.f.read(plain + 28)
        data = self.aes.decrypt(rec[:12], rec[12:], CONTEXT + self.day.encode() + b':' + struct.pack('>QQ', i, self.chunks))
        if len(self.cache) >= 2:
            self.cache.pop(next(iter(self.cache)))
        self.cache[i] = data
        return data

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        self.pos = offset if whence == 0 else self.pos + offset if whence == 1 else self.size + offset
        return self.pos

    def readinto(self, b):
        if self.pos >= self.size:
            return 0
        i, off = divmod(self.pos, self.chunk)
        data = self._record(i)[off:off + len(b)]
        b[:len(data)] = data
        self.pos += len(data)
        return len(data)

    def close(self):
        self.f.close()
        self.cache.clear()
        super().close()


def in_guest():
    return os.environ.get('USERNAME') == 'WDAGUtilityAccount' and (INPUT / 'job.json').is_file()


def main():
    if not in_guest():
        raise SystemExit('refusing to run outside the Windows Sandbox guest')
    import pyzipper
    job = json.loads((INPUT / 'job.json').read_text(encoding='utf-8'))
    keys = {d: base64.b64decode(k, validate=True) for d, k in json.loads(KEYFILE.read_text()).items()}
    out = (OUTPUT / f"{job['name']}.jsonl").open('a', encoding='utf-8')
    total = sum(len(d['want']) for d in job['days'])
    status = dict(name=job['name'], started=time.time(), entries=total, done=0, rows=0, errors=0, timeouts=0, missing=0)

    def save_status(**extra):
        status.update(extra)
        (OUTPUT / f"{job['name']}.status.json").write_text(json.dumps(status))

    ctx = mp.get_context('spawn')
    pool = ctx.Pool(WORKERS, maxtasksperchild=40)
    try:
        for d in job['days']:
            want = set(d['want'])
            seen = set()
            pending = []
            try:
                reader = io.BufferedReader(SealedReader(DAILY / f"{d['day']}.sealed", keys[d['day']], d['day']), buffer_size=1 << 20)
                archive = pyzipper.AESZipFile(reader)
                for info in archive.infolist():
                    stem = info.filename.rsplit('/', 1)[-1].split('.', 1)[0].lower()
                    if stem not in want or stem in seen or info.is_dir() or info.file_size > MAX_MEMBER:
                        continue
                    seen.add(stem)
                    data = None
                    for pw in PASSWORDS:
                        try:
                            data = archive.read(info, pwd=pw)
                            break
                        except RuntimeError:
                            continue
                    if data is None or data[:2] != b'MZ' or hashlib.sha256(data).hexdigest() != stem:
                        status['errors'] += 1
                        out.write(json.dumps(dict(sha256=stem, error='member:not-matching-PE')) + '\n')
                        continue
                    pending.append((stem, pool.apply_async(vectorize, (data,))))
                    del data
                    while len(pending) >= WORKERS * 2:
                        pool = drain(pending, out, status, pool, ctx)
                while pending:
                    pool = drain(pending, out, status, pool, ctx)
                archive.close()
                reader.close()
            except Exception as error:
                status['errors'] += 1
                out.write(json.dumps(dict(day=d['day'], error='archive:' + type(error).__name__ + ':' + str(error)[:80])) + '\n')
            status['missing'] += len(want - seen)
            out.flush()
            save_status(last_day=d['day'])
    finally:
        pool.terminate()
        out.close()
    save_status(finished=time.time(), complete=True)


def drain(pending, out, status, pool, ctx):
    stem, res = pending.pop(0)
    try:
        kind, vec = res.get(SAMPLE_TIMEOUT)
        out.write(json.dumps(dict(sha256=stem, member_sha256=stem, kind=kind, vector=vec)) + '\n')
        status['rows'] += 1
    except mp.TimeoutError:
        status['timeouts'] += 1
        out.write(json.dumps(dict(sha256=stem, member_sha256=stem, error='timeout')) + '\n')
        # A stuck worker blocks the pool: rebuild it and resubmit nothing (the remaining results are lost
        # only for this batch; they are reported as errors so the host can count them).
        for other, _ in pending:
            out.write(json.dumps(dict(sha256=other, member_sha256=other, error='pool-reset')) + '\n')
            status['errors'] += 1
        pending.clear()
        pool.terminate()
        pool = ctx.Pool(WORKERS, maxtasksperchild=40)
    except Exception as error:
        status['errors'] += 1
        out.write(json.dumps(dict(sha256=stem, member_sha256=stem, error=type(error).__name__)) + '\n')
    status['done'] += 1
    if status['done'] % 50 == 0:
        out.flush()
        (OUTPUT / f"{status['name']}.status.json").write_text(json.dumps(status))
    return pool


if __name__ == '__main__':
    main()
