# srv.sys zero-fill guard (KB4012598-v3 backport, Windows 2000)

A binary patch for `srv.sys` 5.00.2195.7367 as shipped in the KB4012598-v3 package for Windows 2000.
The backport closes the original MS17-010 primitive but introduces four zero-fill loops that
compute their length from attacker-controlled SMB transaction offsets without comparing the two
offsets first. When `end < start` the subtraction underflows and the fill writes off the end of the
mapping. This repository documents the defect and carries the patch that adds the missing guard.

Reproduced and verified on Windows 2000 SP4; five identical exploit runs, no account created and
no bugcheck.

## The defect

The v3 package grows the driver by a new section, `.sec10` (RVA `0x3aac0`, size `0x400`). Four of
the fill sites it adds have this shape:

```asm
mov  0x3c(%edx),%edi      ; destination buffer
mov  -0x34(%ebp),%ecx     ; end offset
sub  -0x10(%ebp),%ecx     ; length = end - start
add  -0x10(%ebp),%edi     ; dst = buffer + start
mov  %ecx,%edx
shr  $0x2,%ecx
xor  %eax,%eax
rep  stos                 ; zero 'length' bytes
```

Nothing checks that `end >= start`. Both offsets arrive in the transaction, so a packet that sets
`end < start` produces a huge unsigned count and `rep stos` walks off the mapping.

Crash signature, unauthenticated, on a host with the v3 driver loaded:

```
0x0000001E  KMODE_EXCEPTION_NOT_HANDLED
p1 = 0xC0000005  (access violation, write)
p2 = 0xBF605DC7  -> fault RVA 0x3ADC7, inside .sec10
p3 = 0x00000001
p4 = 0x00073000
```

## Sites

| RVA | buffer | length |
|---|---|---|
| `0x3acd0` | `[obj+0x3c]` | `[ebp-0x18] - [ebp-0x10]` |
| `0x3acef` | `[obj+0x44]` | `[ebp-0x1c] - [ebp-0x3c]` |
| `0x3adc7` | `[obj+0x3c]` | `[ebp-0x34] - [ebp-0x10]` ← crash site |
| `0x3ade6` | `[obj+0x44]` | `[ebp-0x24] - [ebp-0x14]` |

All four are new. The pre-patch 7365 baseline contains 71 `rep stosd` sites and none of them in the
added section; `tools/find_fills.py` prints both sets so this can be checked rather than believed.

## The fix

Zeroing an empty range is a no-op, so the invariant is: skip the fill when the computed length is
`<= 0`. One stub serves all four sites, written into the 56 unused bytes at the tail of `.sec10`
(RVA `0x3ae88`):

```asm
safe_zero:              ; in: ecx = signed byte count, edi = destination
    test %ecx,%ecx
    jle  done
    xor  %eax,%eax
    rep  stosb
 done:
    xor  %eax,%eax
    ret
```

```
85 C9 7E 04 33 C0 F3 AA 33 C0 C3
```

Each site's 16-byte fill sequence is replaced with a 5-byte `call rel32` to the stub plus 11 NOPs.
The call is position-independent, so no `.reloc` entries are added and the section's relocation
coverage is unchanged. Every caller reloads `edi`/`ecx` from its own locals immediately afterwards,
so the stub clobbering those registers is safe at all four sites — checked per site, not assumed.

The byte diff against the shipped driver is exactly: the four call sites, the stub, and the PE
checksum.

## Usage

```bash
# srv.sys from the KB4012598-v3 package
python3 apply_patch.py srv.sys srv-guarded.sys
python3 tools/verify_patch.py srv.sys srv-guarded.sys
```

`apply_patch.py` refuses to run unless the input matches the known v3 build
(`sha256 cfc4d06d…`) and all four sites hold the expected idiom; `--force` overrides the hash check
only. `tools/verify_patch.py` groups the changed byte runs and validates the PE checksum.

```
shipped v3 srv.sys   sha256 cfc4d06dea3bcfa7c23ccf8e2834c491157310f0363b0412330a7c039efe96ab
guarded srv.sys      sha256 f6a5aa2e7945c920c36b267704f2243905fdceeb0c93b823826bc248bc7e67dd
                     (253,472 bytes, PE checksum 0x00044546)
```

## The rebuilt package

`build_wlu.py` turns the KB4012598-v3 `.wlu` you already have into the guarded one: unpack the
cabinet, patch `srv.sys`, repack, then unpack its own output and compare all eleven members. Every
member except the driver must come back byte-identical or it fails.

```bash
python3 build_wlu.py package.wlu srv-guard-kb4012598-v3.wlu
```

Members keep their original timestamps and the replaced driver is stamped with a fixed value, so
two builds of the same inputs are identical — checked, not assumed:

```
srv-guard-kb4012598-v3.wlu   769,058 bytes
                             sha256 6cf1e1d53992f6ed429caaf74f55515576fd136686c2667455f7369868ffaddb
```

The built package is attached to the [release](../../releases) rather than committed here: it
contains a modified Microsoft driver, which is not ours to redistribute from the tree. The script
reproduces it from your own copy at any time.


## Evidence

`evidence/guard_test5.log` — five consecutive `ms17_010_psexec` runs (TARGET 2, `windows/exec`
payload), 25 s apart, each asking for an administrative account:

```
Trying stick 1 (x86)...Miss
Unable to control groom transaction
Exploit completed, but no session was created.
```

Identical on all five runs, with:

- no account created (user enumeration shows only the pre-existing accounts),
- no new bugcheck — the crash dump's mtime did not move,
- normal SMB unaffected: 253,472-byte put/get round trips succeed afterwards.

Unguarded, the same module produces the `0x1E` bugcheck every time. The failure therefore moves
from a kernel fault to an exploit-stage failure at the groom step, which is the intended outcome:
the corrupt transaction never reaches a fill.

That signature is the acceptance criterion. A run that reaches a session, or that writes a new
dump, is visibly different — "no session" on its own is not proof.

## Scope and limitations

- The driver is **unsigned** (the package ships an empty catalogue) and is a modified Microsoft
  binary. This repository contains no binaries for that reason: patch the package you already own.
- Verified on **one** host, Windows 2000 SP4. The four sites are the only unguarded fills the
  backport introduces, but other code paths in `.sec10` were not exhaustively audited.
- The change is meant to be integrated into the backport's own build, not trusted as a black-box
  binary.
- Rollback on a deployed host: keep the original driver as `srv.sys.bak` before swapping.

## Reproducing the crash

```
use exploit/windows/smb/ms17_010_psexec
set RHOSTS <target>
set TARGET 2              # Windows 2000 x86 branch
set PAYLOAD windows/exec
run
```

No credentials are required. Expect the `0x1E` bugcheck above on an unguarded v3 driver.

## Credit

The KB4012598-v3 backport is not ours; this guard is. The original report went to the WLU project
at win2k.org.
