import sys, numpy as np
from pathlib import Path
sys.path.insert(0, r'C:\Users\pc\Downloads\sqlilab\sentinelav\src')
from sentinelav.detection.pe_classifier import features
for f in [r'C:\Windows\System32\notepad.exe', r'C:\Windows\System32\kernel32.dll', r'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.dll']:
    a = features(Path(f).read_bytes()).astype(np.float32)
    b = np.load(Path(r'F:\SentinelAV-Work\finetune\tmp') / (Path(f).name + '.npy'))
    print(Path(f).name, np.array_equal(a, b))
