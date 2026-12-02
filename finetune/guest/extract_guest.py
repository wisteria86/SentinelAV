"""GUEST ONLY. Runs inside the offline Windows Sandbox; refuses to run anywhere else.

For each sealed MalwareBazaar archive: AES-GCM unseal in memory, open the
password-protected ZIP in memory, and compute the pinned EMBER v3 feature vector
for every PE member. The sample is never written to disk and never executed.
Only numeric rows (sha256, PE kind, base64 float32 vector) go to C:\\FT-Output.
"""
import base64
import hashlib
import importlib.util
import io
import json
import multiprocessing as mp
import os
import sys
import time
from pathlib import Path

RUNTIME = Path(r'C:\FT-Runtime')
INPUT = Path(r'C:\FT-Input')
OUTPUT = Path(r'C:\FT-Output')
KEYFILE = Path(r'C:\FT-Local\transfer.key')
FEATURE_SOURCE_SHA256 = 'aa9b29e2267a037ebec0b234234edfc2f8d2316e579ab1a0fba6878e70288eca'
SEAL_CONTEXT = b'SentinelAV-zoo-batch-v1:'
PASSWORDS = (b'infected', b'malware', b'virus')
MAX_MEMBER = 64 * 1024 ** 2
SAMPLE_TIMEOUT = 180

_extractor = None
sys.path[:0] = [str(RUNTIME / 'site')]


def extractor():
    global _extractor
    if _extractor is None:
        path = RUNTIME / 'site' / 'thrember_features' / 'features.py'
        if hashlib.sha256(path.read_bytes()).hexdigest() != FEATURE_SOURCE_SHA256:
            raise SystemExit('extractor identity differs')
        spec = importlib.util.spec_from_file_location('ember_v3_features', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _extractor = module.PEFeatureExtractor()
    return _extractor


def kind_of(data):
    import pefile
    image = pefile.PE(data=data, fast_load=True)
    try:
        d = image.OPTIONAL_HEADER.DATA_DIRECTORY
        return 'Dot_Net' if len(d) > 14 and d[14].VirtualAddress else 'Win64' if image.OPTIONAL_HEADER.Magic == 0x20b else 'Win32'
    finally:
        image.close()


def vectorize(data):
    import numpy as np
    kind = kind_of(data)
    v = np.asarray(extractor().feature_vector(data), dtype=np.float32)
    if v.shape != (2568,) or not np.isfinite(v).all():
        raise ValueError('bad vector')
    return kind, base64.b64encode(v.tobytes()).decode()


def members(raw):
    import pyzipper
    with pyzipper.AESZipFile(io.BytesIO(raw)) as archive:
        for info in archive.infolist():
            if info.is_dir() or info.file_size > MAX_MEMBER:
                continue
            data = None
            for pw in PASSWORDS:
                try:
                    data = archive.read(info, pwd=pw)
                    break
                except RuntimeError:
                    continue
            if data is not None:
                yield info.filename, data


def in_guest():
    if os.environ.get('USERNAME') != 'WDAGUtilityAccount':
        return False
    return Path(r'C:\FT-Input\job.json').is_file()


def main():
    if not in_guest():
        raise SystemExit('refusing to run outside the Windows Sandbox guest')
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    job = json.loads((INPUT / 'job.json').read_text(encoding='utf-8'))
    key = base64.b64decode(KEYFILE.read_text().strip(), validate=True)
    aes = AESGCM(key)
    out = (OUTPUT / f"{job['name']}.jsonl").open('a', encoding='utf-8')
    status = dict(name=job['name'], started=time.time(), entries=len(job['entries']), rows=0, errors=0, timeouts=0)
    ctx = mp.get_context('spawn')
    pool = ctx.Pool(3, maxtasksperchild=50)
    try:
        for n, entry in enumerate(job['entries'], 1):
            try:
                sealed = (INPUT / 'samples' / (entry['blob'] + '.sealed')).read_bytes()
                raw = aes.decrypt(sealed[:12], sealed[12:], SEAL_CONTEXT + entry['blob'].encode())
                for name, data in members(raw):
                    if data[:2] != b'MZ':
                        continue
                    digest = hashlib.sha256(data).hexdigest()
                    try:
                        kind, vec = pool.apply_async(vectorize, (data,)).get(SAMPLE_TIMEOUT)
                    except mp.TimeoutError:
                        status['timeouts'] += 1
                        pool.terminate()
                        pool = ctx.Pool(3, maxtasksperchild=50)
                        out.write(json.dumps(dict(sha256=entry['sha256'], member_sha256=digest, error='timeout')) + '\n')
                        continue
                    except Exception as error:  # parser failure on a malformed PE
                        status['errors'] += 1
                        out.write(json.dumps(dict(sha256=entry['sha256'], member_sha256=digest, error=type(error).__name__)) + '\n')
                        continue
                    out.write(json.dumps(dict(sha256=entry['sha256'], member_sha256=digest, kind=kind, vector=vec)) + '\n')
                    status['rows'] += 1
                del raw
            except Exception as error:
                status['errors'] += 1
                out.write(json.dumps(dict(sha256=entry['sha256'], error='archive:' + type(error).__name__)) + '\n')
            if n % 100 == 0:
                out.flush()
                status['done'] = n
                (OUTPUT / f"{job['name']}.status.json").write_text(json.dumps(status))
    finally:
        pool.terminate()
        out.close()
    status.update(done=len(job['entries']), finished=time.time(), complete=True)
    (OUTPUT / f"{job['name']}.status.json").write_text(json.dumps(status))


if __name__ == '__main__':
    main()
