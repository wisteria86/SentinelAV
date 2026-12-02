"""Download MalwareBazaar daily archives and seal them chunk by chunk while streaming (see daily_common).

Usage: python -I daily_fetch.py 2026-06-10 [2026-06-14 ...]
- TLS is verified against the Windows certificate store (truststore); verification is never disabled.
- The Auth-Key comes from the environment via the repository helper and is never printed or written.
- Only days before 2026-11-17 are accepted (the holdout starts then).
- The chunk count is fixed from Content-Length before streaming, so it can be bound into every record's AAD.
Approved by the user on 2026-11-13.
"""
import hashlib
import json
import os
import ssl
import sys
import time
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, r'C:\Users\pc\Downloads\sqlilab\sentinelav\src')
from daily_common import CHUNK, DAILY, KEYS, aad, header_bytes  # noqa: E402

MAX_DAY = 4 * 1024 ** 3
CONNECTIONS = 6


def fetch(day):
    import truststore
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from sentinelav.lab.qualification.bazaar_corpus import auth_key
    from sentinelav.response.response_files import dpapi
    if not ('2026-05-01' <= day < '2026-11-17') or len(day) != 10:
        raise SystemExit(f'day out of the training window: {day}')
    out = DAILY / f'{day}.sealed'
    if out.exists():
        print(day, 'already sealed'); return
    DAILY.mkdir(parents=True, exist_ok=True); KEYS.mkdir(parents=True, exist_ok=True)
    ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    req = urllib.request.Request(f'https://datalake.abuse.ch/malware-bazaar/daily/{day}.zip',
                                 headers={'Auth-Key': auth_key(), 'User-Agent': 'research-client'})
    key = os.urandom(32)
    aes = AESGCM(key)
    tmp = out.with_suffix('.partial')
    t0 = time.time()
    url, headers = req.full_url, dict(req.header_items())
    head = urllib.request.Request(url, method='HEAD', headers=headers)
    with urllib.request.urlopen(head, timeout=120, context=ctx) as r:
        size = int(r.headers['Content-Length'])
    if not 0 < size <= MAX_DAY:
        raise SystemExit(f'{day}: unexpected size {size}')
    chunks = (size + CHUNK - 1) // CHUNK
    header = header_bytes(dict(day=day, size=size, chunk=CHUNK, chunks=chunks))
    digests = [None] * chunks
    lock = threading.Lock()
    with tmp.open('wb') as f:
        f.write(header)

        def one(i):
            # Each 16 MB chunk is one HTTP Range request, sealed in memory and written at its fixed record offset.
            start, end = i * CHUNK, min(size, (i + 1) * CHUNK) - 1
            for attempt in range(4):
                try:
                    rq = urllib.request.Request(url, headers=dict(headers, Range=f'bytes={start}-{end}'))
                    with urllib.request.urlopen(rq, timeout=120, context=ctx) as r:
                        if r.status != 206:
                            raise IOError(f'range not honoured ({r.status})')
                        buf = r.read(end - start + 2)
                    if len(buf) != end - start + 1:
                        raise IOError(f'chunk {i}: got {len(buf)} bytes')
                    break
                except (IOError, OSError):
                    if attempt == 3:
                        raise
                    time.sleep(5 * (attempt + 1))
            digests[i] = hashlib.sha256(buf).hexdigest()
            nonce = os.urandom(12)
            record = nonce + aes.encrypt(nonce, buf, aad(day, i, chunks))
            del buf
            with lock:
                f.seek(len(header) + i * (CHUNK + 28))
                f.write(record)

        with ThreadPoolExecutor(CONNECTIONS) as pool:
            list(pool.map(one, range(chunks)))
    (KEYS / f'{day}.key.dpapi').write_bytes(dpapi(key))
    tmp.replace(out)
    meta = dict(day=day, bytes=size, chunks=chunks, chunk_sha256=hashlib.sha256(''.join(digests).encode()).hexdigest(),
                connections=CONNECTIONS, seconds=round(time.time() - t0))
    (DAILY / f'{day}.meta.json').write_text(json.dumps(meta), encoding='utf-8')
    print(json.dumps(meta), flush=True)


def main():
    for day in sys.argv[1:]:
        for attempt in range(3):
            try:
                fetch(day)
                break
            except (IOError, OSError) as error:
                print(day, 'retry after', type(error).__name__, str(error)[:120], flush=True)
                (DAILY / f'{day}.partial').unlink(missing_ok=True)
                time.sleep(30 * (attempt + 1))
        else:
            print(day, 'FAILED', flush=True)


if __name__ == '__main__':
    main()
