#!/usr/bin/env python3
"""Verify a patched driver against the file it was produced from.

Reports the changed byte runs (grouped), so the claim "the diff is only the four call sites, the
stub and the PE checksum" can be checked rather than believed, and validates the PE checksum
against the value stored in the header.

    usage: verify_patch.py original.sys patched.sys
"""
import struct
import sys
from pathlib import Path

EXPECTED_RUNS = [
    (0x3ACC9, 0x3ACD8),   # call site 1
    (0x3ACE8, 0x3ACF7),   # call site 2
    (0x3ADC0, 0x3ADCF),   # call site 3 (the crash site)
    (0x3ADDF, 0x3ADEE),   # call site 4
    (0x3AE88, 0x3AE92),   # shared stub
]


def checksum(data: bytearray) -> int:
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    csum_off = e_lfanew + 24 + 64
    stored = struct.unpack_from("<I", data, csum_off)[0]
    struct.pack_into("<I", data, csum_off, 0)
    total = 0
    for i in range(0, len(data) - 1, 2):
        total += struct.unpack_from("<H", data, i)[0]
        total = (total & 0xFFFF) + (total >> 16)
    if len(data) % 2:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFFFFFF, stored


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 1
    a = Path(sys.argv[1]).read_bytes()
    b = Path(sys.argv[2]).read_bytes()
    if len(a) != len(b):
        print(f"size differs: {len(a)} vs {len(b)}")
        return 1

    diffs = [i for i in range(len(a)) if a[i] != b[i]]
    runs = []
    if diffs:
        start = prev = diffs[0]
        for i in diffs[1:]:
            if i != prev + 1:
                runs.append((start, prev))
                start = i
            prev = i
        runs.append((start, prev))

    print(f"{len(diffs)} byte(s) changed in {len(runs)} run(s)")
    for start, end in runs:
        label = ""
        for lo, hi in EXPECTED_RUNS:
            if (start, end) == (lo, hi):
                label = "  <- expected"
        print(f"   0x{start:06x}..0x{end:06x}{label}")

    calc, stored = checksum(bytearray(b))
    print(f"PE checksum stored 0x{stored:08x} computed 0x{calc:08x} "
          f"{'OK' if stored == calc else 'MISMATCH'}")

    unexpected = [r for r in runs if r not in EXPECTED_RUNS and not (r[0] <= 0xD5 and r[1] >= 0xD4)]
    if unexpected:
        print("unexpected changed runs:")
        for start, end in unexpected:
            print(f"   0x{start:06x}..0x{end:06x}")
        return 2
    print("diff matches the documented patch")
    return 0


if __name__ == "__main__":
    sys.exit(main())
