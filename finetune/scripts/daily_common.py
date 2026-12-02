"""Chunk-sealed format for MalwareBazaar daily archives (host side).

A daily archive (a password-protected ZIP of every sample first seen that day) is streamed from
datalake.abuse.ch and sealed chunk by chunk as it arrives, so no plaintext byte of it ever lands on disk:

  b'FTDAY1' | u64 header_len | header JSON | records...
  record i = nonce(12) | AES-256-GCM(chunk_i) incl. 16-byte tag
  AAD_i = b'SentinelAV-ft-daily-v1:' + day + b':' + u64(i) + u64(chunks)   (binds day, position and count)

Every record except the last holds exactly CHUNK plaintext bytes, so the guest can seek to any offset
and decrypt only the records it needs. The per-day key is random, stored DPAPI-protected in data/daily-keys/.
"""
import json
import struct
from pathlib import Path

FT = Path(r'F:\SentinelAV-Work\finetune')
DAILY = FT / 'data' / 'daily'
KEYS = FT / 'data' / 'daily-keys'
MAGIC = b'FTDAY1'
CHUNK = 16 * 1024 * 1024
CONTEXT = b'SentinelAV-ft-daily-v1:'


def aad(day, index, chunks):
    return CONTEXT + day.encode() + b':' + struct.pack('>QQ', index, chunks)


def header_bytes(header):
    raw = json.dumps(header, sort_keys=True).encode()
    return MAGIC + struct.pack('>Q', len(raw)) + raw
