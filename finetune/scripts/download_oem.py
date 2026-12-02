"""Download clean hardware-vendor / system utilities from official vendor URLs and vendor GitHub releases.

Purpose: hard negatives like the hardware-vendor tools that still score highest among clean files.
Approved by the user on 2026-11-13 (plan step 4). Output: data/clean-oem/<product>/ + downloads.json.
Nothing is executed. Files byte-identical to clean REPORT-half files are dropped at extraction.
Deliberately not included: password-recovery / scripting tools commonly abused by malware (NirSoft, AutoHotkey).
"""
import hashlib
import json
import re
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from download_clean import get  # noqa: E402

ROOT = Path(r'F:\SentinelAV-Work\finetune\data\clean-oem')
MAX = 300 * 1024 * 1024

DIRECT = {
    'msi-afterburner': ['https://download.msi.com/uti_exe/vga/MSIAfterburnerSetup.zip'],
    'logitech-ghub': ['https://download01.logi.com/web/ftp/pub/techsupport/gaming/lghub_installer.exe'],
    'intel-dsa': ['https://dsadata.intel.com/installer'],
    'cpuid-cpuz': ['https://download.cpuid.com/cpu-z/cpu-z_2.13-en.zip', 'https://download.cpuid.com/cpu-z/cpu-z_2.12-en.zip'],
    'cpuid-hwmonitor': ['https://download.cpuid.com/hwmonitor/hwmonitor_1.55.zip', 'https://download.cpuid.com/hwmonitor/hwmonitor_1.54.zip'],
    'lenovo-system-update': ['https://download.lenovo.com/pccbbs/thinkvantage_en/system_update_5.08.03.59.exe'],
    'crystaldiskinfo': ['https://sourceforge.net/projects/crystaldiskinfo/files/latest/download'],
    'winscp': ['https://sourceforge.net/projects/winscp/files/latest/download'],
}
GITHUB = {
    'librehardwaremonitor': ('LibreHardwareMonitor/LibreHardwareMonitor', r'LibreHardwareMonitor.*\.zip$'),
    'fancontrol': ('Rem0o/FanControl.Releases', r'FanControl.*\.zip$'),
    'systeminformer': ('winsiderss/systeminformer', r'systeminformer-.*-bin\.zip$'),
    'ventoy': ('ventoy/Ventoy', r'ventoy-[\d.]+-windows\.zip$'),
    'powershell': ('PowerShell/PowerShell', r'PowerShell-[\d.]+-win-(x64|x86)\.zip$'),
    'driverstoreexplorer': ('lostindark/DriverStoreExplorer', r'DriverStoreExplorer.*\.zip$'),
    'openhardwaremonitor-alt': ('hardkernel/odroid-hwmonitor', r'\.zip$'),
    'open-shell': ('Open-Shell/Open-Shell-Menu', r'OpenShellSetup.*\.exe$'),
    'mremoteng': ('mRemoteNG/mRemoteNG', r'mRemoteNG-.*\.zip$'),
    'greenshot': ('greenshot/greenshot', r'Greenshot-INSTALLER-.*\.exe$'),
    'windirstat': ('windirstat/windirstat', r'\.zip$'),
    'nanazip-alt-peazip': ('peazip/PeaZip', r'peazip_portable-[\d.]+\.WIN64\.zip$'),
    'gitextensions': ('gitextensions/gitextensions', r'GitExtensions-Portable-.*\.zip$'),
    'dnspy-alt-ilspy': ('icsharpcode/ILSpy', r'ILSpy_binaries_.*-x64\.zip$'),
}


def save(product, url, data, final, log):
    name = re.sub(r'[^A-Za-z0-9._-]', '_', Path(urllib.parse.urlparse(final).path).name or 'download.bin')[:120]
    if not name.lower().endswith(('.exe', '.zip')):
        name += '.exe' if data[:2] == b'MZ' else '.zip' if data[:2] == b'PK' else '.bin'
    folder = ROOT / product
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_bytes(data)
    log.append(dict(product=product, url=url, final=final, file=str(folder / name), bytes=len(data), sha256=hashlib.sha256(data).hexdigest()))


def main():
    ROOT.mkdir(parents=True, exist_ok=True)
    log = []
    for product, urls in DIRECT.items():
        for url in urls:
            try:
                data, final = get(url, MAX)
                if len(data) > MAX or data[:2] not in (b'MZ', b'PK'):
                    raise ValueError('not a PE/zip or too large')
                save(product, url, data, final, log)
                break  # first working URL per product
            except Exception as error:
                log.append(dict(product=product, url=url, error=type(error).__name__ + ': ' + str(error)[:100]))
        print(product, log[-1].get('file') or log[-1].get('error'), flush=True)
        time.sleep(1)
    for product, (repo, pattern) in GITHUB.items():
        try:
            rel, _ = get(f'https://api.github.com/repos/{repo}/releases/latest', 2 * 1024 * 1024)
            assets = [x for x in json.loads(rel)['assets'] if re.search(pattern, x['name']) and x['size'] <= MAX][:2]
            if not assets:
                raise ValueError('no matching asset')
            for x in assets:
                data, final = get(x['browser_download_url'], MAX)
                save(product, x['browser_download_url'], data, final, log)
        except Exception as error:
            log.append(dict(product=product, url=repo, error=type(error).__name__ + ': ' + str(error)[:100]))
        print(product, log[-1].get('file') or log[-1].get('error'), flush=True)
        time.sleep(1)
    (ROOT / 'downloads.json').write_text(json.dumps(log, indent=1), encoding='utf-8')
    ok = [x for x in log if 'file' in x]
    print(f'{len(ok)} files, {sum(x["bytes"] for x in ok) / 2**20:.0f} MiB')


if __name__ == '__main__':
    main()
