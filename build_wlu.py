#!/usr/bin/env python3
"""Rebuild the KB4012598-v3 .wlu package with the guarded srv.sys inside.

The package is a plain Microsoft Cabinet: `srv.sys`, `empty.cat`, `spmsg.dll`, `spuninst.exe`,
`XPSP4RES.dll` and an `update/` directory (`update.exe`, `update.inf`, `update.ver`, `eula.txt`,
`spcustom.dll`, `updspapi.dll`). Rebuilding it is therefore just: unpack, replace one member,
repack.

Nothing Microsoft-authored is redistributed by this script - you feed it the package you already
have. Every member except `srv.sys` is byte-identical on the way out, and the script proves that
by unpacking its own output and comparing.

Requires `cabextract` and `gcab` on PATH.

    usage: build_wlu.py package.wlu guarded.wlu

Members keep their original timestamps; only srv.sys is stamped with --stamp (default 2026-11-30
00:00:00 UTC) so two builds of the same inputs produce the same file.
"""
import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

MEMBERS = [
    "srv.sys",
    "empty.cat",
    "spmsg.dll",
    "spuninst.exe",
    "XPSP4RES.dll",
    "update/eula.txt",
    "update/spcustom.dll",
    "update/update.exe",
    "update/update.inf",
    "update/update.ver",
    "update/updspapi.dll",
]
DRIVER = "srv.sys"
GUARDED_SHA256 = "f6a5aa2e7945c920c36b267704f2243905fdceeb0c93b823826bc248bc7e67dd"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def extract(cab: Path, into: Path) -> None:
    subprocess.run(["cabextract", "-q", "-d", str(into), str(cab)], check=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("package", type=Path)
    ap.add_argument("output", type=Path)
    ap.add_argument("--stamp", default="2026-11-30T00:00:00+00:00",
                    help="mtime for the replaced driver, for reproducible builds")
    ap.add_argument("--patcher", type=Path, default=Path(__file__).with_name("apply_patch.py"))
    args = ap.parse_args()

    stamp = datetime.fromisoformat(args.stamp).timestamp()

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "src"
        work.mkdir()
        extract(args.package, work)

        missing = [m for m in MEMBERS if not (work / m).exists()]
        if missing:
            print(f"refusing: package is missing {missing}", file=sys.stderr)
            return 1

        original = {m: sha256(work / m) for m in MEMBERS if m != DRIVER}
        mtimes = {m: (work / m).stat().st_mtime for m in MEMBERS}

        patched = Path(tmp) / "srv-guarded.sys"
        subprocess.run([sys.executable, str(args.patcher), str(work / DRIVER), str(patched)],
                       check=True)
        if sha256(patched) != GUARDED_SHA256:
            print(f"refusing: patcher produced {sha256(patched)}, expected {GUARDED_SHA256}",
                  file=sys.stderr)
            return 1
        shutil.copy2(patched, work / DRIVER)
        (work / DRIVER).touch()  # drop the source mtime before stamping
        Path(work / DRIVER).chmod(0o644)

        for member in MEMBERS:
            if member == DRIVER:
                continue
            p = work / member
            p.touch()
            os.utime(p, (mtimes[member], mtimes[member]))
        os.utime(work / DRIVER, (stamp, stamp))

        args.output.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["gcab", "-c", "-z", str(args.output)] + MEMBERS, check=True, cwd=work)

        # Prove it: unpack our own output and compare every member.
        check = Path(tmp) / "check"
        check.mkdir()
        extract(args.output, check)
        for member in MEMBERS:
            want = sha256(patched) if member == DRIVER else original[member]
            got = sha256(check / member)
            if got != want:
                print(f"FAIL {member}: {got} != {want}", file=sys.stderr)
                return 1
        print(f"verified {len(MEMBERS)} members: {DRIVER} guarded, the rest byte-identical")

    print(f"wrote {args.output}  {args.output.stat().st_size} bytes  sha256 {sha256(args.output)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
