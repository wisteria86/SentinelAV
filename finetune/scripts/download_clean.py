"""Download popular clean Windows installers/portable tools from official vendor URLs or vendor GitHub releases.

Each file goes to data/clean-downloads/<product>/ (a folder holding only downloaded data;
nothing there is executed or imported). Approved by the user on 2026-11-12.
Results are listed in data/clean-downloads/downloads.json (url, size, sha256).
"""
import hashlib
import json
import re
import time
import urllib.request
from pathlib import Path

ROOT = Path(r'F:\SentinelAV-Work\finetune\data\clean-downloads')
UA = {'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) research-client'}
MAX = 600 * 1024 * 1024

DIRECT = {
    'firefox': ['https://download.mozilla.org/?product=firefox-latest-ssl&os=win64&lang=en-US',
                'https://download.mozilla.org/?product=firefox-latest-ssl&os=win&lang=en-US'],
    'thunderbird': ['https://download.mozilla.org/?product=thunderbird-latest-SSL&os=win64&lang=en-US'],
    'chrome': ['https://dl.google.com/chrome/install/latest/chrome_installer.exe'],
    'vscode': ['https://update.code.visualstudio.com/latest/win32-x64-user/stable'],
    'putty': ['https://the.earth.li/~sgtatham/putty/latest/w64/putty.exe', 'https://the.earth.li/~sgtatham/putty/latest/w32/putty.exe',
              'https://the.earth.li/~sgtatham/putty/latest/w64/pscp.exe', 'https://the.earth.li/~sgtatham/putty/latest/w32/puttygen.exe'],
    'zoom': ['https://zoom.us/client/latest/ZoomInstallerFull.exe'],
    'steam': ['https://cdn.akamai.steamstatic.com/client/installer/SteamSetup.exe'],
    'discord': ['https://discord.com/api/downloads/distributions/app/installers/latest?channel=stable&platform=win&arch=x64'],
    'sysinternals': ['https://download.sysinternals.com/files/SysinternalsSuite.zip'],
    'teams': ['https://go.microsoft.com/fwlink/?linkid=2196106'],
    'dotnet-runtime': ['https://aka.ms/dotnet/8.0/windowsdesktop-runtime-win-x64.exe'],
    'vcredist': ['https://aka.ms/vs/17/release/vc_redist.x64.exe', 'https://aka.ms/vs/17/release/vc_redist.x86.exe'],
    'spotify': ['https://download.scdn.co/SpotifySetup.exe'],
    'dropbox': ['https://www.dropbox.com/download?plat=win&type=full'],
    'winrar': [],  # no stable official latest URL; skipped
}
# owner/repo -> regex for asset names to take
GITHUB = {
    'notepadplusplus': ('notepad-plus-plus/notepad-plus-plus', r'npp\.[\d.]+\.Installer(\.x64)?\.exe$'),
    'git': ('git-for-windows/git', r'Git-[\d.]+-(64|32)-bit\.exe$'),
    'obs': ('obsproject/obs-studio', r'OBS-Studio-.*-Windows.*Installer\.exe$'),
    'sharex': ('ShareX/ShareX', r'ShareX-[\d.]+-setup\.exe$'),
    'audacity': ('audacity/audacity', r'audacity-win-[\d.]+-(64bit|32bit|x64)\.exe$'),
    'handbrake': ('HandBrake/HandBrake', r'HandBrake-[\d.]+-x86_64-Win_GUI\.exe$'),
    'powertoys': ('microsoft/PowerToys', r'PowerToysUserSetup-[\d.]+-x64\.exe$'),
    'winmerge': ('WinMerge/winmerge', r'WinMerge-[\d.]+-(x64|x86)-Setup\.exe$'),
    'rufus': ('pbatard/rufus', r'rufus-[\d.]+(p)?\.exe$'),
    'keepassxc': ('keepassxreboot/keepassxc', r'KeePassXC-[\d.]+-Win64\.zip$'),
    'brave': ('brave/brave-browser', r'BraveBrowserStandaloneSetup\.exe$'),
    'sevenzip': ('ip7z/7zip', r'7z\d+(-x64)?\.exe$'),
    'nodejs-nvm': ('coreybutler/nvm-windows', r'nvm-setup\.exe$'),
    'everything-terminal': ('microsoft/terminal', r'Microsoft\.WindowsTerminal_.*_x64\.zip$'),
    'gpg4win': ('gpg4win/gpg4win', r'gpg4win-[\d.]+\.exe$'),
    'qbittorrent': ('qbittorrent/qBittorrent', r'qbittorrent_[\d.]+_x64_setup\.exe$'),
    'wireshark': ('wireshark/wireshark', r'Wireshark-[\d.]+-x64\.exe$'),
    'cmake': ('Kitware/CMake', r'cmake-[\d.]+-windows-(x86_64|i386)\.zip$'),
    'ffmpeg': ('BtbN/FFmpeg-Builds', r'ffmpeg-master-latest-win64-gpl\.zip$'),
    'flameshot': ('flameshot-org/flameshot', r'Flameshot-[\d.]+-win64\.zip$'),
    'neovim': ('neovim/neovim', r'nvim-win64\.zip$'),
    'python-embed': ('', ''),  # handled via python.org listing below
}


def get(url, limit=MAX):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=300) as r:
        data = r.read(limit + 1)
        return data, r.url


def save(product, url, data, final):
    if len(data) > MAX:
        return dict(product=product, url=url, error='too large')
    name = re.sub(r'[^A-Za-z0-9._-]', '_', Path(urllib.parse.urlparse(final).path).name or 'download.bin')[:120]
    if not name.lower().endswith(('.exe', '.zip', '.dll')):
        name += '.exe' if data[:2] == b'MZ' else '.zip' if data[:2] == b'PK' else '.bin'
    folder = ROOT / product
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_bytes(data)
    return dict(product=product, url=url, final=final, file=str(folder / name), bytes=len(data), sha256=hashlib.sha256(data).hexdigest())


def main():
    import urllib.parse  # noqa: F401
    ROOT.mkdir(parents=True, exist_ok=True)
    log = []
    for product, urls in DIRECT.items():
        for url in urls:
            try:
                data, final = get(url)
                log.append(save(product, url, data, final))
            except Exception as error:
                log.append(dict(product=product, url=url, error=type(error).__name__ + ': ' + str(error)[:120]))
            print(log[-1].get('file') or log[-1], flush=True)
            time.sleep(1)
    for product, (repo, pattern) in GITHUB.items():
        if not repo:
            continue
        try:
            rel, _ = get(f'https://api.github.com/repos/{repo}/releases/latest', 2 * 1024 * 1024)
            assets = [a for a in json.loads(rel)['assets'] if re.search(pattern, a['name'])][:3]
            if not assets:
                log.append(dict(product=product, url=repo, error='no matching asset'))
            for asset in assets:
                data, final = get(asset['browser_download_url'])
                log.append(save(product, asset['browser_download_url'], data, final))
        except Exception as error:
            log.append(dict(product=product, url=repo, error=type(error).__name__ + ': ' + str(error)[:120]))
        print(log[-1].get('file') or log[-1], flush=True)
        time.sleep(1)
    (ROOT / 'downloads.json').write_text(json.dumps(log, indent=1), encoding='utf-8')
    ok = [x for x in log if 'file' in x]
    print(f'{len(ok)} files, {sum(x["bytes"] for x in ok) / 2**20:.0f} MiB; {len(log) - len(ok)} failures')


if __name__ == '__main__':
    import urllib.parse
    main()
