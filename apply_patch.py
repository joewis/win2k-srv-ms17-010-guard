#!/usr/bin/env python3
"""Guard the four length-computed zero-fills that the KB4012598-v3 backport adds to srv.sys.

The backport grows srv.sys by a new code section, .sec10. Four of the fill sites it introduces
compute a length from two offsets carried in an SMB transaction:

    mov  0x3c(%edx),%edi      ; destination buffer
    mov  -0x34(%ebp),%ecx     ; end offset
    sub  -0x10(%ebp),%ecx     ; length = end - start
    add  -0x10(%ebp),%edi     ; dst = buffer + start
    mov  %ecx,%edx
    shr  $0x2,%ecx
    xor  %eax,%eax
    rep  stos                 ; zero 'length' bytes

Nothing compares the two offsets first. When end < start the subtraction underflows to a huge
unsigned count and the fill writes off the end of the mapping: bugcheck 0x1E, 0xC0000005 (write),
fault RVA 0x3ADC7 (one of the four sites), reachable unauthenticated over MS17-010.

Zeroing an empty range is a no-op, so the invariant is "skip the fill when the length is <= 0".
All four sites are redirected to one shared stub written into the unused tail of .sec10.

    usage: apply_patch.py INPUT OUTPUT [--force]

Exit codes: 0 patched, 1 usage/validation error.
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

# srv.sys 5.00.2195.7367 as shipped in the KB4012598-v3 package.
KNOWN_SHA256 = "cfc4d06dea3bcfa7c23ccf8e2834c491157310f0363b0412330a7c039efe96ab"
IMAGE_BASE_DELTA = 0x10000          # file offset = RVA - DELTA inside .sec10

FILL = bytes.fromhex("8bd1 c1e902 33c0 f3ab 8bca 83e103 f3aa")   # mov/shr/xor/stosd/mov/and/stosb
SITES = (0x4ACC9, 0x4ACE8, 0x4ADC0, 0x4ADDF)                    # VMA, i.e. RVA + IMAGE_BASE
STUB_VA = 0x4AE88                                               # unused tail of .sec10
STUB = bytes.fromhex("85c9 7e04 33c0 f3aa 33c0 c3")             # test/jle/xor/stosb/xor/ret


def pe_checksum(data: bytearray) -> int:
    """Standard PE image checksum. Validated against the shipped file's stored value."""
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    csum_off = e_lfanew + 24 + 64
    struct.pack_into("<I", data, csum_off, 0)
    total = 0
    for i in range(0, len(data) - 1, 2):
        total += struct.unpack_from("<H", data, i)[0]
        total = (total & 0xFFFF) + (total >> 16)
    if len(data) % 2:
        total += data[-1]
        total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (total + len(data)) & 0xFFFFFFFF


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("input", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--force", action="store_true",
                    help="patch even if the input is not the known KB4012598-v3 build")
    args = ap.parse_args()

    data = bytearray(args.input.read_bytes())
    digest = hashlib.sha256(data).hexdigest()
    print(f"input  {args.input}  {len(data)} bytes  sha256 {digest}")
    if digest != KNOWN_SHA256 and not args.force:
        print(f"refusing: not the known v3 build (expected {KNOWN_SHA256}). "
              f"Use --force if you have confirmed the layout yourself.", file=sys.stderr)
        return 1

    for va in SITES:
        off = va - IMAGE_BASE_DELTA
        got = bytes(data[off:off + len(FILL)])
        if got != FILL:
            print(f"refusing: site 0x{va:x} holds {got.hex()}, not the expected fill idiom",
                  file=sys.stderr)
            return 1

    off = STUB_VA - IMAGE_BASE_DELTA
    if any(data[off:off + 40]):
        print(f"refusing: stub area at 0x{STUB_VA:x} is not empty", file=sys.stderr)
        return 1
    data[off:off + len(STUB)] = STUB

    for va in SITES:
        rel = STUB_VA - (va + 5)
        call = b"\xE8" + struct.pack("<i", rel) + b"\x90" * 11
        assert len(call) == len(FILL)
        data[va - IMAGE_BASE_DELTA:va - IMAGE_BASE_DELTA + len(FILL)] = call
        print(f"site 0x{va:x} -> call 0x{STUB_VA:x} (rel {rel:+#x})")

    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    struct.pack_into("<I", data, e_lfanew + 24 + 64, pe_checksum(data))
    args.output.write_bytes(data)
    out_digest = hashlib.sha256(data).hexdigest()
    print(f"wrote  {args.output}  {len(data)} bytes  sha256 {out_digest}")
    print("stub:  test ecx,ecx / jle done / xor eax,eax / rep stosb / done: xor eax,eax / ret")
    return 0


if __name__ == "__main__":
    sys.exit(main())
