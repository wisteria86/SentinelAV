import sys, base64, numpy as np
sys.path.insert(0, r'F:\SentinelAV-Work\finetune\guest')
import extract_guest as g
from pathlib import Path
g.RUNTIME = Path(r'F:\SentinelAV-Work\finetune\guest')
g._extractor = None
out = {}
for f in [r'C:\Windows\System32\notepad.exe', r'C:\Windows\System32\kernel32.dll', r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.dll']:
    kind, vec = g.vectorize(Path(f).read_bytes())
    np.save(Path(r'F:\SentinelAV-Work\finetune\tmp') / (Path(f).name + '.npy'), np.frombuffer(base64.b64decode(vec), dtype=np.float32))
    print(f, kind)
