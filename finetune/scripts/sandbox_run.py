"""Host driver: extract EMBER features from sealed MalwareBazaar corpora inside an offline Windows Sandbox.

Isolation mirrors the repository harness (scripts/lab/Prepare-TestEnvironment.ps1 and
lab/qualification/backend_sandbox.py): networking, vGPU, clipboard, audio, video and
printer disabled, ProtectedClient on, inputs mapped read-only, samples re-sealed with
a fresh transfer key that never touches a mapped folder. The single deviation, approved
by the user on 2026-11-12, is one writable mapped folder (output) that receives only
numeric feature rows; the host validates every row and never executes anything from it.

Safety: refuses to start if any Sandbox is running, if the lock file exists, if the
repository evaluation harness is active, or if C: has less than 10 GiB free.
"""
import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

REPO = Path(r'C:\Users\pc\Downloads\sqlilab\sentinelav')
sys.path.insert(0, str(REPO / 'src'))
from sentinelav.lab.qualification.zoo_inventory import SHA1, blob_identity, seal, unseal  # noqa: E402
from sentinelav.response.response_files import dpapi  # noqa: E402

FT = Path(r'F:\SentinelAV-Work\finetune')
LOCK = FT / 'SANDBOX-IN-USE.txt'
CORPORA = {'train': FT / 'data' / 'bazaar-train', 'dev': Path(r'F:\SentinelAV-Work\datasets\bazaar\dev')}
NEED_C_FREE = 10 * 1024 ** 3 + 512 * 1024 ** 2


def wsb(*args, timeout=120):
    r = subprocess.run(['wsb.exe', *args, '--raw'], capture_output=True, text=True, timeout=timeout)
    if r.returncode:
        raise RuntimeError(f'wsb {args[0]} failed: {(r.stdout + r.stderr)[-300:]}')
    return json.loads(r.stdout) if r.stdout.strip() else {}


def running():
    return wsb('list')['WindowsSandboxEnvironments']


def harness_active():
    ps = ("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match "
          "'SentinelAV-Eval|critical_harness|launch_critical|run_guest_job|Prepare-TestEnvironment|qualification-job' } | "
          "Measure-Object | Select-Object -ExpandProperty Count")
    r = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', ps], capture_output=True, text=True, timeout=60)
    return int((r.stdout or '0').strip() or 0) > 0


def gexec(guest, command, timeout=60):
    r = wsb('exec', '--id', guest, '-r', 'ExistingLogin', '-c', command, timeout=timeout)
    return r.get('ExitCode')


def ps_command(code):
    return 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + base64.b64encode(code.encode('utf-16le')).decode()


def stage(names, kit, limit, done=frozenset()):
    """Unseal each archive in memory with its corpus key and re-seal it with a fresh transfer key."""
    samples = kit / 'input' / 'samples'
    samples.mkdir(parents=True)
    transfer = os.urandom(32)
    entries = []
    for name in names:
        root = CORPORA[name]
        manifest = json.loads((root / 'manifest.json').read_text(encoding='utf-8'))
        key = dpapi((root / 'key.dpapi').read_bytes(), decrypt=True)
        rows = manifest['entries'][:limit] if limit else manifest['entries']
        for item in rows:
            if item['sha256'] in done:
                continue
            if not SHA1.fullmatch(item['blob']):
                raise ValueError('bad blob id')
            data = unseal((root / (item['blob'] + '.sealed')).read_bytes(), key, item['blob'])
            if blob_identity(data) != item['blob'] or len(data) != item['bytes']:
                raise ValueError('sample identity mismatch')
            (samples / (item['blob'] + '.sealed')).write_bytes(seal(data, transfer, item['blob']))
            del data
            entries.append(dict(corpus=name, sha256=item['sha256'], blob=item['blob']))
    return transfer, entries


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
  <MemoryInMB>4096</MemoryInMB>
  <MappedFolders>
    <MappedFolder><HostFolder>{esc(FT / 'guest')}</HostFolder><SandboxFolder>C:\\FT-Runtime</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>{esc(kit / 'input')}</HostFolder><SandboxFolder>C:\\FT-Input</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>
    <MappedFolder><HostFolder>{esc(output)}</HostFolder><SandboxFolder>C:\\FT-Output</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>
  </MappedFolders>
</Configuration>"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--corpora', default='train,dev')
    ap.add_argument('--job', required=True, help='name for this extraction job')
    ap.add_argument('--limit', type=int, default=0, help='first N entries per corpus (smoke test)')
    ap.add_argument('--hours', type=float, default=4)
    ap.add_argument('--skip-done', default='', help='comma list of earlier jobs whose sha256s are skipped')
    a = ap.parse_args()
    if not a.job.isidentifier():
        raise SystemExit('job name must be an identifier')
    if running():
        raise SystemExit('A Windows Sandbox is already running; not starting.')
    if LOCK.exists():
        raise SystemExit(f'Lock file present: {LOCK}')
    if harness_active():
        raise SystemExit('The repository evaluation harness appears to be running; not starting.')
    if shutil.disk_usage('C:\\').free < NEED_C_FREE:
        raise SystemExit('C: needs at least 10 GiB free for the Sandbox')
    guest = str(uuid.uuid4())
    LOCK.write_text(f'finetune feature extraction job {a.job}\nguest {guest}\nstarted {time.strftime("%Y-%m-%d %H:%M:%S")}\n'
                    f'owner: EMBER fine-tune chat (F:\\SentinelAV-Work\\finetune)\n', encoding='utf-8')
    kit = FT / 'sandbox' / ('kit-' + uuid.uuid4().hex)
    output = FT / 'sandbox' / ('out-' + a.job)
    started = False
    try:
        output.mkdir(parents=True, exist_ok=False)
        done = set()
        for job in filter(None, a.skip_done.split(',')):
            for line in (FT / 'sandbox' / f'out-{job}' / f'{job}.jsonl').read_text(encoding='utf-8').splitlines():
                try:
                    done.add(str(json.loads(line).get('sha256', '')))
                except ValueError:
                    pass
        transfer, entries = stage(a.corpora.split(','), kit, a.limit, frozenset(done))
        print('staged', len(entries), 'skipped as done', len(done), flush=True)
        (kit / 'input' / 'job.json').write_text(json.dumps(dict(name=a.job, entries=entries)), encoding='utf-8')
        (kit / 'entries.json').write_text(json.dumps(entries), encoding='utf-8')
        print(f'staged {len(entries)} archives', flush=True)
        if running():
            raise SystemExit('A Sandbox appeared while staging; not starting.')
        wsb('start', '--id', guest, '--config', config(kit, output), timeout=180)
        started = True
        # As the repository harness does: connecting creates the logged-in session that ExistingLogin exec needs.
        # The connect client can keep running (session window) and hold pipes, so never wait on it.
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
        # The transfer key goes to guest-local disk via exec, never into a mapped folder.
        key = base64.b64encode(transfer).decode()
        if gexec(guest, ps_command(f"New-Item -ItemType Directory -Force 'C:/FT-Local'|Out-Null;"
                                    f"[IO.File]::WriteAllText('C:/FT-Local/transfer.key','{key}');exit 0")) != 0:
            raise RuntimeError('could not place transfer key')
        del key, transfer
        launch = ps_command("Start-Process -FilePath 'C:/FT-Runtime/py/python.exe' -ArgumentList @('-I','-S','-B','C:/FT-Runtime/extract_guest.py') "
                            "-WorkingDirectory 'C:/FT-Local' -WindowStyle Hidden -RedirectStandardError 'C:/FT-Local/stderr.txt';exit 0")
        if gexec(guest, launch) != 0:
            raise RuntimeError('could not launch guest extractor')
        status_path = output / f'{a.job}.status.json'
        end = time.monotonic() + a.hours * 3600
        last = None
        while time.monotonic() < end:
            time.sleep(20)
            if status_path.is_file():
                try:
                    status = json.loads(status_path.read_text(encoding='utf-8'))
                except (json.JSONDecodeError, OSError):
                    continue
                if status.get('done') != last:
                    last = status.get('done')
                    print(f"{status.get('done')}/{status['entries']} archives, {status['rows']} rows, {status['errors']} errors, {status['timeouts']} timeouts", flush=True)
                if status.get('complete'):
                    break
            alive = gexec(guest, ps_command("if(Get-Process python -ErrorAction SilentlyContinue){exit 0};exit 1"))
            if alive != 0 and not (status_path.is_file() and json.loads(status_path.read_text(encoding='utf-8')).get('complete')):
                code = gexec(guest, ps_command("$t=[IO.File]::ReadAllText('C:/FT-Local/stderr.txt');if($t.Length -gt 0){exit 90};exit 0"))
                raise RuntimeError(f'guest extractor exited early (stderr present: {code == 90})')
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
        if kit.exists():
            shutil.rmtree(kit / 'input', ignore_errors=True)
        LOCK.unlink(missing_ok=True)
        print('sandbox disposed, staging removed, lock released', flush=True)


if __name__ == '__main__':
    main()
