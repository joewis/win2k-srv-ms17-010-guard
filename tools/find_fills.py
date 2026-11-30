#!/usr/bin/env python3
"""List every `rep stosd` site in a PE with the section it lives in.

The point is comparison: run it on the pre-patch driver and on the backported one and diff the
output. Sites that appear only in the patched file, and only in the section the backport adds, are
the code the backport introduced - which is how the four unguarded fills in this repository were
found.

    usage: find_fills.py srv.sys [srv-patched.sys ...]
"""
import struct
import sys
from pathlib import Path

PATTERN = b"\xf3\xab"   # rep stosd


def sections(data: bytes):
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    count = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    table = e_lfanew + 24 + opt_size
    out = []
    for i in range(count):
        off = table + i * 40
        name = data[off:off + 8].rstrip(b"\0").decode("latin-1")
        vsize, vma, rsize, roff = struct.unpack_from("<IIII", data, off + 8)
        out.append((name, vma, vsize, roff, rsize))
    return out


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 1
    for path in sys.argv[1:]:
        data = Path(path).read_bytes()
        secs = sections(data)
        print(f"== {path}")
        hits = 0
        pos = 0
        while True:
            pos = data.find(PATTERN, pos)
            if pos < 0:
                break
            for name, vma, vsize, roff, rsize in secs:
                if roff <= pos < roff + rsize:
                    print(f"   rva 0x{vma + (pos - roff):06x}  {name}")
                    break
            else:
                print(f"   file 0x{pos:06x}  (outside any section)")
            hits += 1
            pos += 2
        print(f"   total {hits}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
