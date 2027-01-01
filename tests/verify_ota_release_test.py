"""Synthetic release-gate tests; not ESP32 executable firmware."""
from pathlib import Path
import hashlib
import struct
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from verify_ota_release import verify, EXPECTED, VERSION, TABLE_OFFSET, APP_OFF, APP_MAX, FS_OFF, FS_SIZE, FLASH_SIZE

def table_for(entries):
    t = b"".join(struct.pack("<HBBII16sI", 0x50AA, typ, sub, off, size, name.encode(), flags)
                 for name, typ, sub, off, size, flags in entries)
    return (t + b"\xeb\xeb" + b"\xff"*14 + hashlib.md5(t).digest()).ljust(0xc00, b"\xff")

table = table_for(EXPECTED)
app = bytearray(4096)
app[0] = 0xe9
struct.pack_into("<H", app, 12, 9)
struct.pack_into("<I", app, 32, 0xabcd5432)
app[48:48+len(VERSION)] = VERSION.encode()
app[80:80+len(b"HomeKey-ESP32")] = b"HomeKey-ESP32"
app = bytes(app)
fs = b"F" * FS_SIZE
factory = bytearray(b"\xff"*FLASH_SIZE)
factory[TABLE_OFFSET:TABLE_OFFSET+len(table)] = table
factory[APP_OFF:APP_OFF+len(app)] = app
factory[FS_OFF:FS_OFF+FS_SIZE] = fs
factory = bytes(factory)
report = verify(app, fs, factory, table)
assert report["ota_app_free_bytes"] == APP_MAX-len(app)

def rejected(a=app, f=fs, m=factory, t=table):
    try:
        verify(a, f, m, t)
    except ValueError:
        return
    raise AssertionError("invalid release artifacts accepted")

rejected(a=app[:12]+b"\x00\x00"+app[14:]) # wrong chip
rejected(a=app[:48]+b"X"+app[49:]) # wrong version
rejected(a=app[:80]+b"X"+app[81:]) # wrong project
rejected(a=app+b"\x00"*APP_MAX)
rejected(f=fs[:-1])
rejected(m=factory[:-1])
rejected(m=factory[:APP_OFF]+b"\x00"+factory[APP_OFF+1:])
rejected(m=factory[:FS_OFF]+b"\x00"+factory[FS_OFF+1:])
rejected(m=factory[:0x9000]+b"\x00"+factory[0x9001:])
rejected(t=table[:6]+bytes([table[6] ^ 1])+table[7:])
layout = EXPECTED.copy()
layout[2] = ("app0", 0, 0x10, 0x20000, 0x1d0000, 0)
rejected(t=table_for(layout))
print("Release artifact verifier: flash map, chip, app/version, size, matching images and NVS exclusion passed")
