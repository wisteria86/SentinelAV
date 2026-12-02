"""Host driver: extract features from chunk-sealed daily archives inside the offline Windows Sandbox.

Same isolation and pre-start checks as sandbox_run.py (reused from it): networking/vGPU/clipboard/
audio/video/printer disabled, ProtectedClient on, one Sandbox at a time, lock file held, repository
harness idle, C: >= 10.5 GiB free. Mapped folders: guest runtime (read-only), a small kit folder with
job.json (read-only), data/daily with the sealed archives (read-only), and the output folder (write-only
numeric rows; approved 2026-11-12). The per-day keys reach guest-local disk via exec, never a mapped folder.

Usage: python -I sandbox_daily.py --job daily1 --days 2026-06-10,2026-06-14   (days must be sealed and in plan.json)
"""
import argparse
import base64
import json
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from daily_common import DAILY, KEYS  # noqa: E402
from sandbox_run import FT, LOCK, NEED_C_FREE, gexec, harness_active, ps_command, running, wsb  # noqa: E402

MEMORY_MB = 6144


def config(kit, output):
    def esc(p):
        return str(p).replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
    return f"""<Configuration>
  <Networking>Disable</Networking>
  <vGPU>Disable</vGPU>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <AudioInput>Disable</AudioInput>
  <VideoInput>Disable</VideoInput>
  <PrinterRedirection>Disable</PrinterRedirection>
  <ProtectedClient>Enable</ProtectedClient>
  <MemoryInMB>{MEMORY_MB}</MemoryInMB>
  <MappedFolders>
    <MappedFolder><HostFolder>{esc(FT / 'guest')}</HostFolder><SandboxFolder>C:\\FT-Runtime</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>{esc(kit / 'input')}</HostFolder><SandboxFolder>C:\\FT-Input</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>{esc(DAILY)}</HostFolder><SandboxFolder>C:\\FT-Daily</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>{esc(output)}</HostFolder><SandboxFolder>C:\\FT-Output</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
</Configuration>"""


def main():
    from sentinelav.response.response_files import dpapi
    ap = argparse.ArgumentParser()
    ap.add_argument('--job', required=True)
    ap.add_argument('--days', required=True)
    ap.add_argument('--hours', type=float, default=8)
    a = ap.parse_args()
    if not a.job.isidentifier():
        raise SystemExit('job name must be an identifier')
    plan = {d['day']: d['want'] for d in json.loads((DAILY / 'plan.json').read_text(encoding='utf-8'))['days']}
    days = a.days.split(',')
    for d in days:
        if d not in plan or not (DAILY / f'{d}.sealed').is_file():
            raise SystemExit(f'{d}: not planned or not sealed')
    if running():
        raise SystemExit('A Windows Sandbox is already running; not starting.')
    if LOCK.exists():
        raise SystemExit(f'Lock file present: {LOCK}')
    if harness_active():
        raise SystemExit('The repository evaluation harness appears to be running; not starting.')
    if shutil.disk_usage('C:\\').free < NEED_C_FREE:
        raise SystemExit('C: needs at least 10 GiB free for the Sandbox')
    guest = str(uuid.uuid4())
    LOCK.write_text(f'finetune daily extraction job {a.job}\nguest {guest}\nstarted {time.strftime("%Y-%m-%d %H:%M:%S")}\n'
                    f'owner: EMBER fine-tune chat (F:\\SentinelAV-Work\\finetune)\n', encoding='utf-8')
    kit = FT / 'sandbox' / ('kit-' + uuid.uuid4().hex)
    output = FT / 'sandbox' / ('out-' + a.job)
    started = False
    try:
        output.mkdir(parents=True, exist_ok=False)
        (kit / 'input').mkdir(parents=True)
        job = dict(name=a.job, days=[dict(day=d, want=plan[d]) for d in days])
        (kit / 'input' / 'job.json').write_text(json.dumps(job), encoding='utf-8')
        print(f'job {a.job}: {len(days)} days, {sum(len(plan[d]) for d in days)} wanted samples', flush=True)
        if running():
            raise SystemExit('A Sandbox appeared while staging; not starting.')
        wsb('start', '--id', guest, '--config', config(kit, output), timeout=180)
        started = True
        subprocess.Popen(['wsb.exe', 'connect', '--id', guest, '--raw'], stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
        deadline = time.monotonic() + 300
        check = ps_command("if($env:USERNAME -ne 'WDAGUtilityAccount'){exit 81};if(@(Get-NetAdapter|Where-Object Status -eq 'Up').Count -ne 0){exit 82};exit 0")
        last = None
        while True:
            try:
                last = gexec(guest, check)
                if last == 0:
                    break
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                last = str(error)[:160]
            if time.monotonic() > deadline:
                raise RuntimeError(f'guest did not become ready (last check: {last})')
            time.sleep(3)
        print('guest ready; offline verified', flush=True)
        keys = json.dumps({d: base64.b64encode(dpapi((KEYS / f'{d}.key.dpapi').read_bytes(), decrypt=True)).decode() for d in days})
        if gexec(guest, ps_command("New-Item -ItemType Directory -Force 'C:/FT-Local'|Out-Null;"
                                   f"[IO.File]::WriteAllText('C:/FT-Local/daily-keys.json','{keys}');exit 0")) != 0:
            raise RuntimeError('could not place day keys')
        del keys
        launch = ps_command("Start-Process -FilePath 'C:/FT-Runtime/py/python.exe' -ArgumentList @('-I','-S','-B','C:/FT-Runtime/extract_daily.py') "
                            f"-WorkingDirectory 'C:/FT-Local' -WindowStyle Hidden -RedirectStandardError 'C:/FT-Output/{a.job}.stderr.txt';exit 0")
        if gexec(guest, launch) != 0:
            raise RuntimeError('could not launch guest extractor')
        status_path = output / f'{a.job}.status.json'
        end = time.monotonic() + a.hours * 3600
        shown = None
        while time.monotonic() < end:
            time.sleep(30)
            status = None
            if status_path.is_file():
                try:
                    status = json.loads(status_path.read_text(encoding='utf-8'))
                except (json.JSONDecodeError, OSError):
                    pass
            if status and status.get('done') != shown:
                shown = status.get('done')
                print(f"{status['done']}/{status['entries']} samples, {status['rows']} rows, {status['errors']} errors, "
                      f"{status['timeouts']} timeouts, {status['missing']} missing (last day {status.get('last_day')})", flush=True)
            if status and status.get('complete'):
                break
            if gexec(guest, ps_command("if(Get-Process python -ErrorAction SilentlyContinue){exit 0};exit 1")) != 0:
                time.sleep(5)
                status = json.loads(status_path.read_text(encoding='utf-8')) if status_path.is_file() else {}
                if not status.get('complete'):
                    raise RuntimeError('guest extractor exited early; see ' + str(output / f'{a.job}.stderr.txt'))
                break
        else:
            raise RuntimeError('time budget exhausted')
    finally:
        if started:
            try:
                wsb('stop', '--id', guest, timeout=120)
            except Exception as error:
                print('stop failed:', error, flush=True)
            if any(r['Id'] == guest for r in running()):
                print('WARNING: guest still listed after stop; lock kept', flush=True)
                raise SystemExit(3)
        shutil.rmtree(kit, ignore_errors=True)
        LOCK.unlink(missing_ok=True)
        print('sandbox disposed, kit removed, lock released', flush=True)


if __name__ == '__main__':
    main()
