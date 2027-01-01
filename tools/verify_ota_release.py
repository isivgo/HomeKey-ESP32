#!/usr/bin/env python3
"""Verify the original v0.9 ESP32-S3 unencrypted flash map and matching files.

This is a release gate, not a flasher or a substitute for secure boot. The
original v0.9 partition CSV and SDK defaults are separately pinned in CI.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct

FLASH_SIZE = 0x400000
TABLE_OFFSET = 0x8000
EXPECTED = [
    ("nvs", 1, 2, 0x9000, 0x10000, 0),
    ("otadata", 1, 0, 0x19000, 0x2000, 0),
    ("app0", 0, 0x10, 0x20000, 0x1E0000, 0),
    ("app1", 0, 0x11, 0x200000, 0x1E0000, 0),
    ("spiffs", 1, 0x82, 0x3E0000, 0x20000, 0),
]
APP_OFF, APP_MAX = EXPECTED[2][3:5]
FS_OFF, FS_SIZE = EXPECTED[4][3:5]
VERSION = "1.0.0-rc.2"


def check(ok, error):
    if not ok:
        raise ValueError(error)


def parse_table(table):
    check(32 <= len(table) <= 0x1000 and len(table) % 32 == 0,
          "invalid partition table length")
    entries = []
    for pos in range(0, len(table), 32):
        row = table[pos:pos+32]
        if row[:2] == b"\xeb\xeb":
            check(row[2:16] == b"\xff" * 14 and
                  row[16:] == hashlib.md5(table[:pos]).digest(),
                  "partition table checksum mismatch")
            check(table[pos+32:] == b"\xff" * (len(table)-pos-32),
                  "unexpected data after partition checksum")
            return entries
        magic, typ, subtype, offset, size, name, flags = struct.unpack("<HBBII16sI", row)
        check(magic == 0x50AA, "unexpected partition entry")
        entries.append((name.split(b"\0", 1)[0].decode("ascii"),
                        typ, subtype, offset, size, flags))
    raise ValueError("partition table checksum missing")


def verify(app, filesystem, factory, table):
    check(parse_table(table) == EXPECTED, "flash map differs from upstream v0.9")
    check(288 <= len(app) <= APP_MAX and app[0] == 0xE9,
          "OTA app size/header invalid")
    check(struct.unpack_from("<H", app, 12)[0] == 9, "app is not ESP32-S3")
    check(struct.unpack_from("<I", app, 32)[0] == 0xABCD5432,
          "app descriptor missing: not a standalone ESP-IDF app")
    check(app[48:80].split(b"\0", 1)[0] == VERSION.encode(),
          "app version does not match release candidate")
    check(app[80:112].split(b"\0", 1)[0] == b"HomeKey-ESP32",
          "wrong app project")
    check(len(filesystem) == FS_SIZE, "LittleFS image isn't the full 128 KiB")
    check(len(factory) == FLASH_SIZE, "factory image isn't the original 4 MiB")
    check(factory[TABLE_OFFSET:TABLE_OFFSET+len(table)] == table, "factory partition table mismatch")
    check(factory[APP_OFF:APP_OFF+len(app)] == app, "factory app/OTA app mismatch")
    check(factory[FS_OFF:FS_OFF+FS_SIZE] == filesystem, "factory filesystem mismatch")
    nvs_off, nvs_size = EXPECTED[0][3:5]
    check(factory[nvs_off:nvs_off+nvs_size] == b"\xff" * nvs_size, "factory unexpectedly populates NVS")
    files = {"esp32s3.firmware.ota.bin": app, "littlefs.bin": filesystem,
             "esp32s3.firmware.factory.bin": factory}
    return {
        "version": VERSION,
        "target": "esp32s3",
        "original_layout": "upstream v0.9, 4MiB, unencrypted",
        "partition_table_sha256": hashlib.sha256(table).hexdigest(),
        "partitions": [{"name": n, "offset": o, "size": s} for n, _, _, o, s, _ in EXPECTED],
        "ota_app_bytes": len(app),
        "ota_app_free_bytes": APP_MAX-len(app),
        "files": {n: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()} for n, data in files.items()},
        "validation": "build compatibility only; physical migration and rollback not yet certified",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    b = args.build
    report = verify((b/"HomeKey-ESP32.bin").read_bytes(), (b/"spiffs.bin").read_bytes(),
                    (b/"merged-binary.bin").read_bytes(), (b/"partition_table/partition-table.bin").read_bytes())
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    print(f"v0.9 flash layout verified: {report['ota_app_bytes']} app bytes; {report['ota_app_free_bytes']} bytes free")
    print("Matching OTA, LittleFS and factory binaries verified; NVS blank in factory image")


if __name__ == "__main__":
    main()
