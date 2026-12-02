"""Run the whole daily-archive plan: download+seal (thread) overlapped with Sandbox extraction (batches).

- At most --max-sealed sealed days wait on disk (F: quota); the fetcher pauses until a batch is extracted.
- Batches of --batch days go to sandbox_daily.py as jobs daily<N>. If the Sandbox is busy (another chat,
  lock file, harness running), the batch waits and retries every 10 minutes; nothing is ever forced.
- After a successful job its sealed days and day keys are deleted; finished days are listed in data/daily/done.json.
Usage: python -I daily_pipeline.py [--batch 3] [--max-sealed 5]
"""
import argparse
import json
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from daily_common import DAILY, FT, KEYS  # noqa: E402

PY = sys.executable
LOG = FT / 'logs'


def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--batch', type=int, default=3)
    ap.add_argument('--max-sealed', type=int, default=5)
    a = ap.parse_args()
    plan = [d['day'] for d in json.loads((DAILY / 'plan.json').read_text(encoding='utf-8'))['days']]
    done_path = DAILY / 'done.json'
    done = json.loads(done_path.read_text()) if done_path.exists() else {'days': [], 'jobs': []}
    todo = [d for d in plan if d not in done['days']]
    failed = set()
    fetch_done = threading.Event()

    def sealed_waiting():
        return [d for d in todo if (DAILY / f'{d}.sealed').exists() and d not in done['days']]

    def fetcher():
        for d in todo:
            while len(sealed_waiting()) >= a.max_sealed:
                time.sleep(60)
            if (DAILY / f'{d}.sealed').exists():
                continue
            r = subprocess.run([PY, '-I', str(FT / 'scripts' / 'daily_fetch.py'), d], capture_output=True, text=True)
            ok = (DAILY / f'{d}.sealed').exists()
            log('fetch', d, 'ok' if ok else 'FAILED', (r.stdout.strip().splitlines() or [''])[-1][:160])
            if not ok:
                failed.add(d)
        fetch_done.set()

    threading.Thread(target=fetcher, daemon=True).start()
    n = len(done['jobs'])
    while True:
        ready = sealed_waiting()
        if not ready and fetch_done.is_set():
            break
        if len(ready) < a.batch and not fetch_done.is_set():
            time.sleep(60)
            continue
        batch = ready[:a.batch]
        n += 1
        job = f'daily{n}'
        log('sandbox', job, batch)
        with (LOG / f'sandbox-{job}.log').open('w', encoding='utf-8') as f:
            r = subprocess.run([PY, '-I', str(FT / 'scripts' / 'sandbox_daily.py'), '--job', job, '--days', ','.join(batch)],
                               stdout=f, stderr=subprocess.STDOUT)
        text = (LOG / f'sandbox-{job}.log').read_text(encoding='utf-8')
        if r.returncode == 0 and 'lock released' in text:
            for d in batch:
                (DAILY / f'{d}.sealed').unlink(missing_ok=True)
                (KEYS / f'{d}.key.dpapi').unlink(missing_ok=True)
            done['days'] += batch
            done['jobs'].append(dict(job=job, days=batch))
            done_path.write_text(json.dumps(done, indent=1))
            log('done', job, text.strip().splitlines()[-2][:200] if len(text.strip().splitlines()) > 1 else '')
        else:
            n -= 1
            out = FT / 'sandbox' / f'out-{job}'
            busy = any(s in text for s in ('already running', 'Lock file present', 'harness appears', 'needs at least'))
            log('sandbox not run' if busy else 'sandbox FAILED', job, text.strip().splitlines()[-1][:200] if text.strip() else r.returncode)
            if not busy:
                # keep the failed output for inspection under a new name and stop: a person should look
                if out.exists():
                    out.rename(out.with_name(out.name + f'-failed-{int(time.time())}'))
                raise SystemExit('sandbox job failed; pipeline stopped')
            if out.exists() and not any(out.iterdir()):
                out.rmdir()
            time.sleep(600)
    log('all done; failed fetches:', sorted(failed))


if __name__ == '__main__':
    main()
